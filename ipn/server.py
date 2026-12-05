"""Bounded, direct-mTLS HTTP development adapter. No merchant Core/runtime dependency."""
from contextlib import suppress
import argparse
import base64
import json
import logging
import os
from pathlib import Path
import re
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import BoundedSemaphore, Event, Thread
from time import monotonic

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import psycopg

from .gateway import AuthenticatedGateway, GatewayError, MAX_BODY, ParticipantCredential, parse_message, server_tls_context
from .ledger import ClearingError, Ledger

LOG = logging.getLogger("ipn")
_XML = {
    '/v1/iso20022/pacs008': 'pacs008',
    '/v1/iso20022/pacs002': 'pacs002',
    '/v1/iso20022/pacs028': 'pacs028',
}


class DevelopmentServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, address, tls, gateway, ledger, peers, ancillary=None):
        super().__init__(address, Handler)
        self.tls, self.gateway, self.ledger, self.ancillary = tls, gateway, ledger, ancillary
        self.connections = BoundedSemaphore(32)
        self.peer_slots = {peer: BoundedSemaphore(4) for peer in peers}

    def process_request(self, request, client_address):
        if not self.connections.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.connections.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(5)
            with self.tls.wrap_socket(request, server_side=True) as tls_sock:
                self.finish_request(tls_sock, client_address)
        except (ssl.SSLError, OSError):
            pass  # No request bodies, addresses, credentials, or exception strings in logs.
        finally:
            self.shutdown_request(request)
            self.connections.release()


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'
    server_version = 'ELEPAY-IPN-Development'
    sys_version = ''

    def log_message(self, *_):
        pass

    def _reply(self, status, payload):
        encoded = json.dumps(payload, separators=(',', ':'), default=str).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(encoded)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self):
        self._handle('GET')

    def do_POST(self):
        self._handle('POST')

    def _handle(self, method):
        self.close_connection = True
        try:
            max_request_path = 120
            if len(self.path) > max_request_path or not re.fullmatch(r'/[A-Za-z0-9/_-]+', self.path):
                raise GatewayError(400, 'invalid_path')
            lengths = self.headers.get_all('Content-Length', [])
            if self.headers.get('Transfer-Encoding') or len(lengths) > 1:
                raise GatewayError(400, 'invalid_framing')
            length = 0
            if lengths:
                if not re.fullmatch(r'[0-9]{1,8}', lengths[0]):
                    raise GatewayError(400, 'invalid_framing')
                length = int(lengths[0])
            elif method == 'POST':
                raise GatewayError(411, 'length_required')
            if length > MAX_BODY:
                raise GatewayError(413, 'payload_too_large')
            if method == 'GET' and length:
                raise GatewayError(400, 'unexpected_body')
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise GatewayError(400, 'incomplete_body')
            actor = self.server.gateway.authenticate(self.connection, method, self.path, self.headers, raw)
            gate = self.server.peer_slots[actor]
            if not gate.acquire(blocking=False):
                raise GatewayError(429, 'participant_busy')
            try:
                result = self._dispatch(method, actor, raw)
            finally:
                gate.release()
            self._reply(200, result)
        except (GatewayError, ClearingError) as exc:
            self._reply(exc.status, {'error': exc.code})
        except (psycopg.OperationalError, psycopg.errors.QueryCanceled, psycopg.errors.LockNotAvailable):
            self._reply(503, {'error': 'temporarily_unavailable'})
        except psycopg.Error as exc:
            LOG.error("database_failure sqlstate=%s", exc.sqlstate)
            self._reply(500, {'error': 'internal_error'})
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass
        except Exception as exc:
            LOG.error("request_failure type=%s", type(exc).__name__)
            with suppress(OSError):
                self._reply(500, {'error': 'internal_error'})

    def _dispatch(self, method, actor, raw):
        l = self.server.ledger
        if self.path == '/v1/inbox' and method == 'GET':
            return {'transfers': l.inbox(actor)}
        if self.path == '/v1/events' and method == 'POST':
            if self.headers.get_content_type() != 'application/json':
                raise GatewayError(415, 'json_required')
            try:
                def unique_object(items):
                    result = dict(items)
                    if len(items) != len(result):
                        raise ValueError()
                    return result

                data = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object)
                if not isinstance(data,dict) or set(data) - {'after','limit'}:
                    raise ValueError()
                after = data.get('after',0)
                events = l.events(actor,after,data.get('limit',100))
                return {'events':events,'next_cursor':events[-1]['sequence'] if events else after}
            except (ValueError,TypeError,RecursionError):
                raise GatewayError(400, 'invalid_event_cursor') from None
        if self.path == '/health' and method == 'GET':
            return {'status': 'ok', 'mode': 'development'}
        if method != 'POST' or self.path not in _XML:
            if self.server.ancillary is not None:
                if method == 'POST' and self.headers.get_content_type() != 'application/json':
                    raise GatewayError(415, 'json_required')
                return self.server.ancillary(method, self.path, actor, raw)
            raise GatewayError(404, 'unknown_route')
        if self.headers.get_content_type() not in ('application/xml', 'text/xml'):
            raise GatewayError(415, 'xml_required')
        kind = _XML[self.path]
        msg = parse_message(raw, kind)
        if kind == 'pacs008':
            return l.create(actor, msg['ReceiverId'], msg['EndToEndId'], msg['Amount'], msg.get('RequestReference'))
        if kind == 'pacs002':
            return l.decide(actor, msg['EndToEndId'], msg['Status'])
        return l.status(actor, msg['EndToEndId'])


def dsn_from_env():
    if os.getenv('IPN_MODE', 'development') != 'development':
        raise SystemExit("Only isolated development mode is supported; live operation is disabled.")
    value = os.environ['IPN_DB_DSN']
    name = psycopg.conninfo.conninfo_to_dict(value).get('dbname', '')
    if not re.fullmatch(r'elepay_ipn_[a-z0-9_]+', name):
        raise SystemExit("Use an explicitly named and separately provisioned elepay_ipn_* database.")
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    init = sub.add_parser('init-db')
    init.add_argument('--demo', action='store_true')
    init.add_argument('--runtime-role')
    sub.add_parser('audit')
    serve = sub.add_parser('serve')
    serve.add_argument('--host', default='127.0.0.1')
    serve.add_argument('--port', type=int, default=8443)
    args = parser.parse_args()
    l = Ledger(dsn_from_env())
    if args.command == 'init-db':
        from psycopg import sql
        with l.connect() as db:
            populated = db.execute("""SELECT EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n
                    ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN ('r','p','v','m','f')) AS yes""").fetchone()['yes']
            if populated:
                raise SystemExit("Initialization requires an empty isolated database.")
            db.execute(Path(__file__).with_name('schema.sql').read_text())
            extra = Path(__file__).with_name('ancillary.sql')
            db.execute(extra.read_text())
            db.execute("ALTER TABLE transfers ADD FOREIGN KEY (payment_request) REFERENCES ipn_payment_request(reference)")
            if args.demo:
                db.execute("INSERT INTO participants(id,merchant_verified) VALUES ('BANK-A',true),('BANK-B',true),('BANK-C',false)")
                db.execute("INSERT INTO positions(participant,opening,available) SELECT id,1000,1000 FROM participants")
                db.execute("INSERT INTO ipn_verified_merchant(participant,account,approved_at) VALUES ('BANK-A','BANK-A',clock_timestamp())")
            if args.runtime_role:
                role = sql.Identifier(args.runtime_role)
                attrs = db.execute("""SELECT current_user AS owner, rolname, rolsuper, rolcreaterole, rolcreatedb,
                        rolreplication, rolbypassrls,
                        EXISTS (SELECT 1 FROM pg_auth_members WHERE member = pg_roles.oid) AS memberships
                        FROM pg_roles WHERE rolname=%s""", (args.runtime_role,)).fetchone()
                if not attrs or attrs['rolname'] == attrs['owner'] or any(attrs[k] for k in
                        ('rolsuper','rolcreaterole','rolcreatedb','rolreplication','rolbypassrls','memberships')):
                    raise SystemExit("Runtime role must be a separate unprivileged role without memberships.")
                db.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(role))
                db.execute(sql.SQL("GRANT EXECUTE ON FUNCTION lock_ipn_participants(text,text), lock_participant_event_cursors(text[]) TO {}").format(role))
                db.execute(sql.SQL("GRANT SELECT ON ALL TABLES IN SCHEMA public TO {}").format(role))
                db.execute(sql.SQL("GRANT INSERT ON journal,transfers,ingress_nonces,ingress_windows TO {}").format(role))
                db.execute(sql.SQL("GRANT UPDATE (state,decided_at) ON transfers TO {}").format(role))
                db.execute(sql.SQL("GRANT UPDATE (available,reserved) ON positions TO {}").format(role))
                db.execute(sql.SQL("GRANT UPDATE ON chain_head,ingress_windows TO {}").format(role))
                db.execute(sql.SQL("GRANT DELETE ON ingress_nonces TO {}").format(role))
                db.execute(sql.SQL("GRANT EXECUTE ON FUNCTION lock_ipn_verified_merchant(text,text), ipn_record_bad_signature(text,integer) TO {}").format(role))
                for permission, tables in {
                    'INSERT': 'ipn_alias,ipn_attestation_nonce,ipn_alias_lookup,ipn_alias_route,ipn_alias_port,ipn_payment_request',
                    'UPDATE': 'ipn_alias,ipn_alias_lookup,ipn_alias_port,ipn_payment_request',
                    'DELETE': 'ipn_alias_route,ipn_alias_port,ipn_attestation_nonce,ipn_alias_lookup,ipn_risk_window',
                }.items():
                    db.execute(sql.SQL("GRANT {} ON {} TO {}").format(
                        sql.SQL(permission),sql.SQL(',').join(map(sql.Identifier,tables.split(','))),role))
    elif args.command == 'audit':
        ok = l.audit()
        print('PASS: journal hash chain, final states and prefunded positions reconcile' if ok else 'FAIL: reconciliation')
        raise SystemExit(0 if ok else 1)
    else:
        with l.connect() as db:
            identified = db.execute("""SELECT to_regclass('public.chain_head') IS NOT NULL
                                       AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolbypassrls
                                       AND NOT has_table_privilege(current_user,'public.journal','UPDATE')
                                       AND NOT has_table_privilege(current_user,'public.journal','DELETE')
                                       AND NOT has_table_privilege(current_user,'public.journal','TRUNCATE') AS ok
                                       FROM pg_roles WHERE rolname=current_user""").fetchone()
            if not identified or not identified['ok']:
                raise SystemExit("Serve requires the isolated IPN schema and least-privilege runtime role.")
        config = json.loads(Path(os.environ['IPN_CREDENTIALS']).read_text())
        peers = {}
        for row in config:
            fp = row['fingerprint']
            if fp in peers:
                raise SystemExit("Duplicate certificate fingerprint.")
            peers[fp] = ParticipantCredential(row['participant'],
                Ed25519PublicKey.from_public_bytes(base64.b64decode(row['signing_public_key'], validate=True)))
        with l.connect() as db:
            known = {r['id'] for r in db.execute('SELECT id FROM participants')}
            if not {c.participant_id for c in peers.values()} <= known:
                raise SystemExit("A credential refers to an unregistered participant.")
        tls = server_tls_context(os.environ['IPN_TLS_CERT'], os.environ['IPN_TLS_KEY'], os.environ['IPN_TLS_CA'])
        done = Event()

        def clock():
            next_prune = monotonic() + 60
            while not done.wait(0.3):
                try:
                    l.expire()
                    if sec and monotonic() >= next_prune:
                        next_prune = monotonic() + 60
                        sec.prune_ephemera()
                except psycopg.Error as exc:
                    LOG.error("expiry_job_failure sqlstate=%s", exc.sqlstate)

        from .integration import ancillary_from_env
        ancillary = ancillary_from_env(l)
        sec = ancillary.service if ancillary else None
        gateway = AuthenticatedGateway(peers, l.admit,
            on_bad_signature=sec.record_bad_signature if sec else None)
        with DevelopmentServer((args.host, args.port), tls, gateway, l, {c.participant_id for c in peers.values()},
                           ancillary) as server:
            Thread(target=clock, daemon=True).start()
            print(f'IPN development listening on {args.host}:{server.server_port}', flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                done.set()


if __name__ == '__main__':
    main()
