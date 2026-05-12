import http.server
import socketserver
import os
import sys

PORT = 8080

class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        # Default to reach.html if root is accessed
        if self.path == '/':
            self.path = '/reach.html'
        return super().do_GET()

if __name__ == "__main__":
    # Change to the directory of this script
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    
    with socketserver.TCPServer(("", PORT), Handler) as httpd:
        print("=" * 50)
        print(f" Reachability Test Server running at:")
        print(f" http://127.0.0.1:{PORT}")
        print("=" * 50)
        print(" Use this to test OS-level firewall blocking.")
        print(" Press Ctrl+C to stop.")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nShutting down server.")
            sys.exit(0)
