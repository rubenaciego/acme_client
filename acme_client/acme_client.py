import requests
import base64
import acme_client.jose as jose
from Crypto.PublicKey import ECC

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

        print(reply_json)
        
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

        print(reply_json)
        self.authorizations = reply_json['authorizations']
        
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


    def get_challenge(self, auth_url):
        reply = self.post_as_get(auth_url)
        reply_json = reply.json()
        print(reply_json)
        return reply_json['challenges']
    

    def challenge_ready(self, url):
        msg_json = jose.create_jws({}, self.nonce, url, self.key, 'ES256', self.account_url)
        headers = {'Content-Type': 'application/jose+json'}
        reply = requests.post(url, json=msg_json, headers=headers, verify=self.server_cert)
        self.__update_nonce(reply)
        return reply
    

    def verify_challenge(self, challenge_url):
        reply = self.post_as_get(challenge_url)
        reply_json = reply.json()
        print(reply.text)
        return reply_json['status'] == 'valid'


    def revoke(self):
        pass
