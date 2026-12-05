"""Optional bounded, signed development JSON transport for directory and Request to Pay."""
import base64
import binascii
from dataclasses import asdict
import json
import os

from psycopg.rows import tuple_row

from .ancillary import Ancillary, AncillaryError, Principal
from .gateway import GatewayError

_FIELDS = {
    '/v1/alias/register': {'kind','alias','attestation'},
    '/v1/alias/lookup': {'kind','alias'},
    '/v1/alias/port/start': {'kind','alias','destination'},
    '/v1/alias/port/claim': {'kind','alias','token','attestation'},
    '/v1/rtp/create': {'payer','amount','idempotency_key'},
    '/v1/rtp/status': {'reference'},
    '/v1/rtp/decide': {'reference','accept'},
}
_STATUS = {'invalid':400,'denied':403,'not_found':404,'conflict':409,'rate_limited':429}

def _decode_keys():
    values = [os.getenv(k) for k in ('IPN_ALIAS_KEY_B64','IPN_ATTESTATION_KEY_B64')]
    if all(a is None for a in values):
        return None
    try:
        return [base64.b64decode(a, validate=True) for a in values]
    except (TypeError, ValueError, binascii.Error) as exc:
        raise SystemExit('Two distinct base64 ancillary keys are required.') from exc


def ancillary_from_env(ledger):
    keys = _decode_keys()
    return None if keys is None else AncillaryAdapter(ledger, keys)


class AncillaryAdapter:
    def __init__(self, ledger, keys):
        def connect():
            db = ledger.connect()
            db.row_factory = tuple_row
            return db
        self.service = Ancillary(connect, *keys)

    def __call__(self, method, path, actor, raw):
        if method != 'POST' or path not in _FIELDS:
            raise GatewayError(404,'unknown_route')

        def unique(pairs):
            out = dict(pairs)
            if len(out) != len(pairs):
                raise ValueError('duplicate field')
            return out

        try:
            m = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
            if not isinstance(m,dict) or set(m) != _FIELDS[path] or any(
                    not isinstance(v,str) for k,v in m.items() if k != 'accept') or (
                    'accept' in m and type(m['accept']) is not bool):
                raise ValueError('invalid fields')
        except (ValueError, RecursionError):
            raise GatewayError(400,'invalid_fields') from None

        # Phase 1 transport authenticates a participant, not individual end users.
        # This mapping deliberately exposes only that participant's development test account.
        p, s = Principal(actor,actor),self.service
        try:
            if path == '/v1/alias/register':
                s.register_alias(p,m['kind'],m['alias'],m['attestation'])
                return {'status':'registered'}
            if path == '/v1/alias/lookup':
                item = s.resolve_alias(p,m['kind'],m['alias'])
                if item is None:
                    raise GatewayError(404,'alias_not_found')
                return {'token':item.token,'masked_name':item.masked_name,'assurance':item.assurance}
            if path == '/v1/alias/port/start':
                who = Principal(m['destination'],m['destination'])
                return {'token':s.begin_port(p,m['kind'],m['alias'],who)}
            if path == '/v1/alias/port/claim':
                s.claim_port(p,m['kind'],m['alias'],m['token'],m['attestation'])
                return {'status':'ported'}
            if path == '/v1/rtp/create':
                payer = Principal(m['payer'],m['payer'])
                return asdict(s.create_request(p,payer,m['amount'],m['idempotency_key']))
            if path == '/v1/rtp/status':
                return asdict(s.get_request(p,m['reference']))
            return asdict(s.decide_request(p,m['reference'],m['accept']))
        except AncillaryError as exc:
            raise GatewayError(_STATUS.get(exc.category,400),exc.code.lower()) from None
