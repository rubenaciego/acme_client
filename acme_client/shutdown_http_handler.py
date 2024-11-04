from http.server import BaseHTTPRequestHandler
import threading

class ShutdownHTTPHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write("Shutdown server".encode("utf-8"))

        if self.path == '/shutdown':
            t = threading.Thread(target = self.server.shutdown)
            t.daemon = True
            t.start()
