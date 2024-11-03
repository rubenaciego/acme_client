import requests
import base64
import acme_client.jose as jose
from Crypto.PublicKey import ECC
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.x509 import NameOID
from cryptography import x509

class ACMEClient:
    def __init__(self, domains, dir_url, server_cert=True):
        self.domains = domains
        self.dir_url = dir_url
        self.server_cert = server_cert
        self.key = ECC.generate(curve='p256')

        self.nonce = None
        self.dir = None
        self.account = None


    def __update_nonce(self, reply):
        if 'Replay-Nonce' in reply.headers:
            self.nonce = reply.headers['Replay-Nonce']

    
    def __generate_csr(self):
        self.certificate_key = rsa.generate_private_key(65537, 2048)
        self.certificate_key_str = self.certificate_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption())
        
        csr_builder = x509.CertificateSigningRequestBuilder().subject_name(
            x509.Name([
                x509.NameAttribute(NameOID.COUNTRY_NAME, u"CH"),
                x509.NameAttribute(NameOID.COMMON_NAME, u"Network Security")
                ]))
        alt_names = []

        for domain in self.domains:
            alt_names.append(x509.DNSName(domain))

        csr_builder = csr_builder.add_extension(x509.SubjectAlternativeName(alt_names), critical=False)

        csr = csr_builder.sign(self.certificate_key, hashes.SHA256())
        return csr.public_bytes(serialization.Encoding.DER)


    def get_directory(self):
        response = requests.get(url=self.dir_url, verify=self.server_cert)
        self.dir = response.json()


    def get_nonce(self):
        reply = requests.head(self.dir['newNonce'], verify=self.server_cert)
        self.__update_nonce(reply)


    def new_account(self):
        newacc_url = self.dir['newAccount']
        acc_json = {'termsOfServiceAgreed': True}
        msg_json = jose.create_jws(acc_json, self.nonce, newacc_url, self.key, 'ES256')
        headers = {'Content-Type': 'application/jose+json'}
        reply = requests.post(newacc_url, json=msg_json, headers=headers, verify=self.server_cert)
        reply_json = reply.json()
        
        if reply_json['status'] == 'valid':
            self.account_url = reply.headers['Location']
        
        self.__update_nonce(reply)


    def new_order(self):
        identifiers = []

        for domain in self.domains:
            identifiers.append({'type': 'dns', 'value': domain})
        
        order_json = {'identifiers': identifiers}
        order_url = self.dir['newOrder']
        msg_json = jose.create_jws(order_json, self.nonce, order_url, self.key, 'ES256', self.account_url)
        headers = {'Content-Type': 'application/jose+json'}
        reply = requests.post(order_url, json=msg_json, headers=headers, verify=self.server_cert)
        reply_json = reply.json()

        self.authorizations = reply_json['authorizations']
        self.finalize_url = reply_json['finalize']
        self.order_url = reply.headers['Location']
        self.__update_nonce(reply)


    def post_as_get(self, url):
        msg_json = jose.create_jws(None, self.nonce, url, self.key, 'ES256', self.account_url)
        headers = {'Content-Type': 'application/jose+json'}
        reply = requests.post(url, json=msg_json, headers=headers, verify=self.server_cert)
        self.__update_nonce(reply)
        return reply
    

    def key_auth(self, token):
        thumbprint = base64.urlsafe_b64encode(jose.thumbprint(self.key)).rstrip(b'=')
        key_auth = token.encode() + b'.' + thumbprint
        return key_auth


    def get_challenges(self, auth_url):
        reply = self.post_as_get(auth_url)
        reply_json = reply.json()
        return reply_json['challenges'], reply_json['identifier']['value']
    

    def challenge_ready(self, url):
        msg_json = jose.create_jws({}, self.nonce, url, self.key, 'ES256', self.account_url)
        headers = {'Content-Type': 'application/jose+json'}
        reply = requests.post(url, json=msg_json, headers=headers, verify=self.server_cert)
        self.__update_nonce(reply)
        return reply
    

    def verify_challenge(self, auth_url):
        reply = self.post_as_get(auth_url)
        return reply
    

    def finalize(self):
        csr = self.__generate_csr()
        csr_encoded = base64.urlsafe_b64encode(csr).rstrip(b'=').decode()
        msg_json = jose.create_jws({'csr': csr_encoded}, self.nonce, self.finalize_url, self.key, 'ES256', self.account_url)
        headers = {'Content-Type': 'application/jose+json'}
        reply = requests.post(self.finalize_url, json=msg_json, headers=headers, verify=self.server_cert)
        self.__update_nonce(reply)
        return reply


    def get_certificate(self):
        reply = self.post_as_get(self.certificate_url)
        self.certificate = reply.text
        return self.certificate


    def revoke(self):
        cert = x509.load_pem_x509_certificate(self.certificate.encode(), default_backend())
        cert_encoded = base64.urlsafe_b64encode(cert.public_bytes(serialization.Encoding.DER)).rstrip(b'=').decode()
        msg_json = jose.create_jws({'certificate': cert_encoded}, self.nonce, self.dir['revokeCert'], self.key, 'ES256', self.account_url)
        headers = {'Content-Type': 'application/jose+json'}
        reply = requests.post(self.dir['revokeCert'], json=msg_json, headers=headers, verify=self.server_cert)
        self.__update_nonce(reply)
        return reply
