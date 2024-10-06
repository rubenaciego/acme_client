from http.server import HTTPServer
from threading import Thread
from dnslib.server import DNSServer

from acme_client.dns01_handler import DNS01Handler
from acme_client.http01_handler import HTTP01Handler
from acme_client.https_handler import HTTPSHandler
from acme_client.shutdown_http_handler import ShutdownHTTPHandler

import argparse
import ipaddress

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
    print(args)

    dns01_server = DNSServer(DNS01Handler(), port=10053, address="0.0.0.0")
    https_server = HTTPServer(("0.0.0.0", 5001), HTTP01Handler)
    http01_server = HTTPServer(("0.0.0.0", 5002), HTTPSHandler)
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
