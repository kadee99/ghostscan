"""Local-only GhostScan dashboard and offline archive scoring. No live scanning."""
import argparse
import gzip
import hashlib
import json
import secrets
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TOOLS = ROOT.parent / 'tools'
sys.path.insert(0, str(TOOLS if TOOLS.exists() else ROOT.parent))
MAX_UPLOAD = 8 * 1024 * 1024
MAX_EXPANDED = 64 * 1024 * 1024

def load_report():
    local = ROOT / 'results.json'
    if local.exists():
        return json.loads(local.read_text())
    return json.loads((ROOT.parent/'results'/'stage3_verified_model.json').read_text())

def train(data_dir, report):
    from run_stage3 import FILES, build_blocks, load_packets
    from grouped_validation import fit_training, rf_factory
    import pandas as pd
    paths = [data_dir / f for f in FILES]
    for p in paths:
        if hashlib.sha256(p.read_bytes()).hexdigest() != report['input_sha256'][p.name]:
            raise ValueError('Training file checksum mismatch: ' + p.name)
    lab = pd.read_csv(paths[2]); labels = dict(zip(lab.ip,lab.label.str.split('_').str[0]))
    original, augmented = build_blocks(load_packets(paths[0]), load_packets(paths[1]), labels)
    return fit_training(original, augmented, rf_factory)

def handler(report, model, token, port):
    class Handler(BaseHTTPRequestHandler):
        timeout = 30
        def reply(self, status, data, kind='application/json'):
            if not isinstance(data, bytes): data = json.dumps(data,allow_nan=False).encode()
            self.send_response(status); self.send_header('Content-Type',kind)
            self.send_header('Content-Length',str(len(data))); self.send_header('Cache-Control','no-store')
            self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Referrer-Policy','no-referrer')
            self.send_header('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
            self.end_headers(); self.wfile.write(data)
        def do_GET(self):
            if self.headers.get('Host') != f'127.0.0.1:{port}': return self.reply(403,{'error':'Local host only'})
            if self.path == '/': return self.reply(200,(ROOT/'index.html').read_bytes(),'text/html; charset=utf-8')
            if self.path == '/api/report': return self.reply(200,{'report':report,'scoring':model is not None,'token':token})
            return self.reply(404,{'error':'Not found'})
        def do_POST(self):
            if self.path != '/api/score': return self.reply(404,{'error':'Not found'})
            if self.headers.get('Host') != f'127.0.0.1:{port}' or self.headers.get('Origin') != f'http://127.0.0.1:{port}' or not secrets.compare_digest(self.headers.get('X-GhostScan-Token',''),token):
                return self.reply(403,{'error':'Local session required'})
            if model is None: return self.reply(503,{'error':'Start with --data-dir to enable scoring'})
            try:
                n=int(self.headers.get('Content-Length','0'))
                if not 0<n<=MAX_UPLOAD: return self.reply(413,{'error':'Archive must be 1 byte to 8 MiB'})
                data=self.rfile.read(n)
                if len(data)!=n: raise ValueError('Incomplete upload')
                import io
                with gzip.GzipFile(fileobj=io.BytesIO(data)) as source:
                    if len(source.read(MAX_EXPANDED + 1)) > MAX_EXPANDED:
                        raise ValueError('Expanded archive too large')
                from run_stage3 import score_archive
                with tempfile.TemporaryDirectory() as d:
                    p=Path(d)/'capture.tar.gz'; p.write_bytes(data)
                    result=score_archive(p,model,report['threshold'])
                return self.reply(200,{'round3':result})
            except Exception:
                return self.reply(400,{'error':'Archive could not be verified or scored. Check format, labels and checksums.'})
    return Handler

def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--data-dir',type=Path); p.add_argument('--port',type=int,default=8765)
    a=p.parse_args(); report=load_report(); model=train(a.data_dir,report) if a.data_dir else None
    print(f'GhostScan: http://127.0.0.1:{a.port} (Ctrl+C to stop)',flush=True)
    with HTTPServer(('127.0.0.1',a.port),handler(report,model,secrets.token_hex(32),a.port)) as server: server.serve_forever()
if __name__=='__main__': main()
