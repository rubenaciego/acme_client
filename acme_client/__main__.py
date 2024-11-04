from http.server import HTTPServer
from threading import Thread, Condition
from dnslib.server import DNSServer

from acme_client.dns01_handler import DNS01Handler
from acme_client.http01_handler import HTTP01Handler
from acme_client.https_handler import HTTPSHandler
from acme_client.shutdown_http_handler import ShutdownHTTPHandler
from acme_client.acme_client import ACMEClient

from Crypto.Hash import SHA256

import argparse
import ipaddress
import base64
import time
import ssl

ACME_SERVER_CERT = 'project/pebble.minica.pem'

if __name__ == "__main__":
    parser = argparse.ArgumentParser(prog='acme_client',
        description='ACME client, Netork Security Project 1')
    
    parser.add_argument('challenge_type', type=str,
        help='challenge type (dns-01 or http-01)',
        choices=['dns01', 'http01'])
    parser.add_argument('--dir', metavar='DIR_URL', type=str,
        help='ACME server directory URL',
        required=True)
    parser.add_argument('--record', metavar='IPv4_ADDRESS', type=ipaddress.IPv4Address,
        help='IPv4 address to be returned by DNS server for all A-record queries',
        required=True)
    parser.add_argument('--domain', type=str,
        help='domain for which to request the certificate',
        action='append', required=True)
    parser.add_argument('--revoke',
        help='immediately revoke the certificate after obtaining it',
        action='store_true',
        default=False, required=False)
    
    args = parser.parse_args()
    args.challenge_type = args.challenge_type.replace('01', '-01')
    address = str(args.record)

    dns01_handler = DNS01Handler(args.domain, args.record)
    dns01_server = DNSServer(dns01_handler, port=10053, address=address)
    https_server = HTTPServer((address, 5001), HTTPSHandler)
    http01_server = HTTPServer((address, 5002), HTTP01Handler)
    shutdown_http_server = HTTPServer((address, 5003), ShutdownHTTPHandler)

    dns01_thread = Thread(target = dns01_server.server.serve_forever)
    http01_thread = Thread(target = http01_server.serve_forever)
    https_thread = Thread(target = https_server.serve_forever)
    shutdown_http_thread = Thread(target = shutdown_http_server.serve_forever)
    dns01_thread.daemon = True
    http01_thread.daemon = True
    https_thread.daemon = True
    shutdown_http_thread.daemon = True

    dns01_thread.start()
    http01_thread.start()
    https_thread.start()
    shutdown_http_thread.start()

    acme_client = ACMEClient(args.domain, args.dir, ACME_SERVER_CERT)
    acme_client.get_directory()
    acme_client.get_nonce()
    acme_client.new_account()
    acme_client.new_order()

    for auth in acme_client.authorizations:
        # perform challenge for every authorization
        challenges, domain = acme_client.get_challenges(auth)
        challenges = [c for c in challenges if c['type'] == args.challenge_type]
        assert len(challenges) == 1
        challenge = challenges[0]
        
        challenge_url = challenge['url']
        token = challenge['token']
        key_auth = acme_client.key_auth(token)

        challenge_cond = Condition()

        match args.challenge_type:
            case 'http-01':
                HTTP01Handler.setup_challenge(token, key_auth, challenge_cond)
            case 'dns-01':
                record = base64.urlsafe_b64encode(SHA256.new(key_auth).digest()).rstrip(b'=')
                dns01_handler.setup_challenge(domain, record, challenge_cond)

        acme_client.challenge_ready(challenge_url)

        # poll authentication status
        with challenge_cond:
            challenge_cond.wait()
            reply = acme_client.verify_challenge(auth)
            status = reply.json()['status']
    
        while not status in ('valid', 'invalid'):
            time.sleep(1)
            reply = acme_client.verify_challenge(auth)
            status = reply.json()['status']

        if status == 'invalid':
            print(reply.text)
            exit(1)

        match args.challenge_type:
            case 'http-01':
                HTTP01Handler.clean_challenge()
            case 'dns-01':
                dns01_handler.clean_challenge()
    
    # wait for order to be ready
    reply = acme_client.post_as_get(acme_client.order_url)
    status = reply.json()['status']
    while not status in ('ready', 'invalid'):
        time.sleep(1)
        reply = acme_client.post_as_get(acme_client.order_url)
        status = reply.json()['status']

    if status == 'invalid':
        print(reply.text)
        exit(1)
    
    acme_client.finalize()

    # wait for certificate to be ready
    reply = acme_client.post_as_get(acme_client.order_url)
    status = reply.json()['status']
    while not status in ('valid', 'invalid'):
        time.sleep(1)
        reply = acme_client.post_as_get(acme_client.order_url)
        status = reply.json()['status']

    if status == 'invalid':
        print(reply.text)
        exit(1)
    
    acme_client.certificate_url = reply.json()['certificate']
    acme_client.get_certificate()

    with open('certificate.pem', 'w+') as f:
        f.write(acme_client.certificate)
    with open('certkey.pem', 'wb+') as f:
        f.write(acme_client.certificate_key_str)

    sslctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sslctx.check_hostname = False
    sslctx.load_cert_chain(certfile='certificate.pem', keyfile="certkey.pem")
    https_server.socket = sslctx.wrap_socket(https_server.socket, server_side=True)

    if args.revoke:
        acme_client.revoke()

    shutdown_http_thread.join()
    dns01_server.stop()
    http01_server.shutdown()
    https_server.shutdown()
