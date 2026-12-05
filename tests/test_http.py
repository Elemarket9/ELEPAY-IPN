import base64
from datetime import UTC, datetime
import http.client
import json
import os
from pathlib import Path
import ssl
from threading import Thread
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import pytest

from ipn.demo_credentials import generate
from ipn.gateway import AuthenticatedGateway, ParticipantCredential, DEVELOPMENT_NS, server_tls_context, signing_input
from ipn.ledger import Ledger
from ipn.server import DevelopmentServer


@pytest.fixture
def svc(tmp_path):
    if 'IPN_TEST_DSN' not in os.environ:
        pytest.skip('requires dedicated PostgreSQL development')
    root = tmp_path / 'credentials'
    generate(root)
    entries = json.loads((root/'credentials.json').read_text())
    peers = {e['fingerprint']:ParticipantCredential(e['participant'],
             Ed25519PublicKey.from_public_bytes(base64.b64decode(e['signing_public_key']))) for e in entries}
    ledger = Ledger(os.environ['IPN_TEST_DSN'])
    tls = server_tls_context(root/'server.pem',root/'server.key',root/'ca.pem')
    gateway = AuthenticatedGateway(peers, ledger.admit)
    with DevelopmentServer(('127.0.0.1',0),tls,gateway,ledger,[p.participant_id for p in peers.values()]) as server:
        task = Thread(target=server.serve_forever,daemon=True)
        task.start()
        try:
            yield root,server.server_address[1],ledger
        finally:
            server.shutdown()
            task.join(timeout=2)


def call(root: Path, port, actor, kind, xml, nonce=None, cert=True):
    path = '/v1/iso20022/' + kind
    body = f'<{kind} xmlns="{DEVELOPMENT_NS}">{xml}</{kind}>'.encode()
    return signed_call(root,port,actor,path,body,'application/xml',nonce,cert)


def signed_call(root, port, actor, path, body, content_type, nonce=None, cert=True):
    ctx = ssl.create_default_context(cafile=root/'ca.pem')
    if cert:
        ctx.load_cert_chain(root/f'{actor}.pem',root/f'{actor}.key')
    at = datetime.now(UTC).strftime('%Y-%m-%dT%H:%M:%SZ')
    nonce = nonce or uuid4().hex
    key = serialization.load_pem_private_key((root/f'{actor}-signing.key').read_bytes(), password=None)
    signature = base64.urlsafe_b64encode(key.sign(signing_input('POST',path,nonce,at,body))).decode().rstrip('=')
    c = http.client.HTTPSConnection('127.0.0.1', port, context=ctx, timeout=3)
    try:
        c.request('POST',path,body,{'Content-Type':content_type,'X-IPN-Timestamp':at,
                                  'X-IPN-Nonce':nonce,'X-IPN-Signature':signature})
        response = c.getresponse()
        return response.status, json.loads(response.read())
    finally:
        c.close()


def test_real_https_flow(svc):
    root, port, ledger = svc
    ident = f'<EndToEndId>{uuid4()}</EndToEndId>'
    create = ident + '<ReceiverId>BANK-B</ReceiverId><Amount>21.0075</Amount>'
    nonce = uuid4().hex
    assert call(root,port,'BANK-A','pacs008',create,nonce)[1]['state'] == 'AWAITING'
    assert call(root,port,'BANK-A','pacs008',create,nonce) == (409, {'error':'replayed_request'})
    status_code,status = call(root,port,'BANK-C','pacs028',ident)
    assert status_code == 404 and status['error'] == 'transfer_not_found'
    assert call(root,port,'BANK-B','pacs002',ident+'<Status>ACCP</Status>')[1]['state'] == 'SETTLED_FINAL'
    assert call(root,port,'BANK-A','pacs028',ident)[1]['amount'] == '21.0075'
    assert ledger.audit()


def test_no_client_certificate_no_http(svc):
    root, port, _ = svc
    with pytest.raises((ssl.SSLError,http.client.RemoteDisconnected,ConnectionResetError)):
        call(root,port,'BANK-A','pacs028',f'<EndToEndId>{uuid4()}</EndToEndId>',cert=False)


def test_cli_starts_using_restricted_role(tmp_path):
    import select
    import subprocess
    import sys

    if 'IPN_TEST_DSN' not in os.environ:
        pytest.skip('requires dedicated PostgreSQL development')
    root = tmp_path / 'fixture'
    generate(root)
    env = dict(os.environ, IPN_MODE='development', IPN_DB_DSN=os.environ['IPN_TEST_DSN'],
               IPN_CREDENTIALS=str(root/'credentials.json'), IPN_TLS_CERT=str(root/'server.pem'),
               IPN_TLS_CA=str(root/'ca.pem'), IPN_TLS_KEY=str(root/'server.key'))
    proc = subprocess.Popen([sys.executable,'-m','ipn.server','serve','--port','0'],
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        assert select.select([proc.stdout],[],[],10)[0], 'server did not start'
        result = proc.stdout.readline().strip()
        assert result.startswith('IPN development listening on '), result
        port = int(result.rsplit(':',1)[1])
        assert call(root,port,'BANK-A','pacs028',f'<EndToEndId>{uuid4()}</EndToEndId>') == (
            404, {'error':'transfer_not_found'})
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def test_signed_event_feed_participant_scope_and_checkpoint(svc):
    root,port,_=svc
    transfer=str(uuid4())
    ident=f'<EndToEndId>{transfer}</EndToEndId>'
    def feed(actor, body=b'{}'):
        return signed_call(root,port,actor,'/v1/events',body,'application/json')
    assert feed('BANK-A',b'[]') == (400,{'error':'invalid_event_cursor'})
    seen=feed('BANK-A')[1]['next_cursor']
    other=feed('BANK-C')[1]['next_cursor']
    create=ident+'<ReceiverId>BANK-B</ReceiverId><Amount>0.4321</Amount>'
    assert call(root,port,'BANK-A','pacs008',create)[0] == 200
    assert call(root,port,'BANK-B','pacs002',ident+'<Status>ACCP</Status>')[0] == 200
    def body(after, limit=100):
        return json.dumps({'after':after,'limit':limit}).encode()
    status,first=feed('BANK-A',body(seen,1))
    assert status==200 and [e['kind'] for e in first['events']]==['TRANSFER_RESERVED']
    status,final=feed('BANK-A',body(first['next_cursor'],1))
    assert status==200 and [(e['transfer_id'],e['kind']) for e in final['events']]==[(transfer,'TRANSFER_SETTLED')]
    assert feed('BANK-C', body(other))[1]['events']==[]
