from http.server import HTTPServer
from threading import Thread
from dnslib.server import DNSServer

from acme_client.dns01_handler import DNS01Handler
from acme_client.http01_handler import HTTP01Handler
from acme_client.https_handler import HTTPSHandler
from acme_client.shutdown_http_handler import ShutdownHTTPHandler
from acme_client.acme_client import ACMEClient

import argparse
import ipaddress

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

    dns01_handler = DNS01Handler(args.domain, args.record)
    dns01_server = DNSServer(dns01_handler, port=10053, address="0.0.0.0")
    https_server = HTTPServer(("0.0.0.0", 5001), HTTPSHandler)
    http01_server = HTTPServer(("0.0.0.0", 5002), HTTP01Handler)
    shutdown_http_server = HTTPServer(("0.0.0.0", 5003), ShutdownHTTPHandler)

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
        challenges = acme_client.get_challenge(auth)

        for challenge in challenges:
            challenge_type = challenge['type']
            if challenge_type in ('http-01', 'dns-01'):
                # perform the first compatible challenge we find
                challenge_url = challenge['url']
                token = challenge['token']
                key_auth = acme_client.key_auth(token).decode()

                match challenge_type:
                    case 'http-01':
                        HTTP01Handler.setup_challenge(token, key_auth)
                    case 'dns-01':
                        dns01_handler.setup_challenge(token, key_auth)

                retry = True
                while retry:
                    res = acme_client.challenge_ready(challenge_url)
                    retry = res.json()['status'] == 'pending'
                    print()
                    print(challenge)
                    print(res.json())

    if args.revoke:
        acme_client.revoke()

    shutdown_http_thread.join()
