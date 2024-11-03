import base64
import json
from Crypto.Hash import SHA256
from Crypto.Signature import DSS

def create_jws(payload_json, nonce, url, key, alg, kid=None):
    assert alg == 'ES256'
    protected_json = {'nonce': nonce, 'alg': alg, 'url': url}

    if kid:
        protected_json['kid'] = kid
    else:
        point_x = base64.urlsafe_b64encode(key.pointQ.x.to_bytes(32)).rstrip(b'=').decode()
        point_y = base64.urlsafe_b64encode(key.pointQ.y.to_bytes(32)).rstrip(b'=').decode()

        jwk = {'kty': 'EC', 'use': 'sig', 'crv': 'P-256', 'x': point_x, 'y': point_y}
        protected_json['jwk'] = jwk

    protected_encoded = base64.urlsafe_b64encode(json.dumps(protected_json).encode()).rstrip(b'=')
    if payload_json == None:
        payload_encoded = b''
    else:
        payload_encoded = base64.urlsafe_b64encode(json.dumps(payload_json).encode()).rstrip(b'=')

    msg = protected_encoded + b'.' + payload_encoded

    signer = DSS.new(key, 'fips-186-3')
    signature = signer.sign(SHA256.new(msg))
    signature_encoded = base64.urlsafe_b64encode(signature).rstrip(b'=')

    return {'protected': protected_encoded.decode(), 'payload': payload_encoded.decode(), 'signature': signature_encoded.decode()}


def thumbprint(key):
    point_x = base64.urlsafe_b64encode(key.pointQ.x.to_bytes(32)).rstrip(b'=').decode()
    point_y = base64.urlsafe_b64encode(key.pointQ.y.to_bytes(32)).rstrip(b'=').decode()

    jwk = {'kty': 'EC', 'crv': 'P-256', 'x': point_x, 'y': point_y}
    
    return SHA256.new(json.dumps(jwk, separators=(',', ':'), sort_keys=True).encode()).digest()
