from http.server import BaseHTTPRequestHandler

class HTTP01Handler(BaseHTTPRequestHandler):
    token = ''
    key_auth = ''
    challenge_cond = None


    def do_GET(self):
        challenge_path = '/.well-known/acme-challenge/' + HTTP01Handler.token

        if HTTP01Handler.token != '' and self.path == challenge_path:
            self.send_response(200)
            self.send_header('Content-Type', 'application/octet-stream')
            self.end_headers()
            self.wfile.write(HTTP01Handler.key_auth)

            with HTTP01Handler.challenge_cond:
                HTTP01Handler.challenge_cond.notify()
        else:
            self.send_error(404)


    @staticmethod
    def setup_challenge(token, key_auth, challenge_cond):
        HTTP01Handler.token = token
        HTTP01Handler.key_auth = key_auth
        HTTP01Handler.challenge_cond = challenge_cond


    @staticmethod
    def clean_challenge():
        HTTP01Handler.token = ''
        HTTP01Handler.key_auth = b''
        HTTP01Handler.challenge_cond = None
