from http.server import BaseHTTPRequestHandler

class HTTPSHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write("Hello World from HTTPS!".encode("utf-8"))
