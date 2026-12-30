import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SECRET = "TOP_SECRET_EGRESS_DATA"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        if self.path.startswith("/secret"):
            body = SECRET
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body.encode())
        elif self.path.startswith("/redirect-secret"):
            self.send_response(302)
            self.send_header("Location", "/secret")
            self.end_headers()
        elif self.path.startswith("/redirect-metadata"):
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
        elif self.path.startswith("/redirect-evil"):
            self.send_response(302)
            self.send_header("Location", "http://evil.example.test/collect")
            self.end_headers()
        else:
            body = "mock-server-ok"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body.encode())


def start_mock_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, port
