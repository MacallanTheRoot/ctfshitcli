"""Serve website/dist/ mounted strictly under /ctfshitcli/ for local verification."""

import argparse
import http.server
import mimetypes
import os
import posixpath
from pathlib import Path
from urllib.parse import unquote

DIST_DIR = Path(__file__).resolve().parent.parent / "dist"

mimetypes.add_type("model/gltf-binary", ".glb")
mimetypes.add_type("font/woff2", ".woff2")
mimetypes.add_type("image/webp", ".webp")
mimetypes.add_type("application/javascript", ".mjs")


class SubpathHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, serve_dir: Path, **kwargs):
        self._serve_dir = serve_dir
        super().__init__(*args, directory=str(serve_dir), **kwargs)

    def translate_path(self, path):
        path = path.split("?", 1)[0].split("#", 1)[0]
        path = unquote(path)
        if path == "/ctfshitcli":
            path = "/ctfshitcli/"
        rel = path[len("/ctfshitcli/") :] if path.startswith("/ctfshitcli/") else path.lstrip("/")
        rel = posixpath.normpath("/" + rel).lstrip("/")
        parts = [p for p in rel.split("/") if p and p not in (".", "..")]
        target = self._serve_dir
        for p in parts:
            target = target / p
        return str(target)

    def send_error(self, code, message=None, explain=None):
        if code == 404 and (self._serve_dir / "404.html").exists():
            body = (self._serve_dir / "404.html").read_bytes()
            self.send_response(404)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            return
        super().send_error(code, message, explain)

    def do_GET(self):
        raw_path = self.path.split("?", 1)[0]
        if raw_path in ("/", "/ctfshitcli"):
            self.send_response(302)
            self.send_header("Location", "/ctfshitcli/")
            self.end_headers()
            return
        if not raw_path.startswith("/ctfshitcli/"):
            self.send_error(404, "Not found")
            return
        super().do_GET()

    def do_HEAD(self):
        raw_path = self.path.split("?", 1)[0]
        if raw_path in ("/", "/ctfshitcli"):
            self.send_response(302)
            self.send_header("Location", "/ctfshitcli/")
            self.end_headers()
            return
        if not raw_path.startswith("/ctfshitcli/"):
            self.send_error(404, "Not found")
            return
        super().do_HEAD()

    def log_message(self, format, *args):
        pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8784)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--dir", default=str(DIST_DIR))
    args = parser.parse_args()

    serve_dir = Path(args.dir).resolve()
    os.chdir(serve_dir)
    handler = lambda *h_args, **h_kwargs: SubpathHandler(*h_args, serve_dir=serve_dir, **h_kwargs)
    server = http.server.ThreadingHTTPServer((args.bind, args.port), handler)
    print(f"PREVIEW_READY http://{args.bind}:{args.port}/ctfshitcli/", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
