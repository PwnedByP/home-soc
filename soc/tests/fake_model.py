"""A stand-in for an OpenAI-compatible model server, for the lab test only.

It answers every chat completion with a fixed explanation and picks the first candidate technique it was offered,
so the test can check the whole path (request, checking, storing, showing) without downloading a model."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CALLS = []


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._json(200, {'calls': len(CALLS)})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get('content-length') or 0)))
        CALLS.append(body)
        incident = json.loads(body['messages'][1]['content'])
        candidates = [t['id'] for t in incident['candidate_techniques']]
        answer = {'summary': f'Fake model: {incident["incident"]["title"]}.', 'confidence': 'medium',
                  'next_steps': ['Check the evidence below.'], 'techniques': candidates[:1]}
        self._json(200, {'choices': [{'message': {'role': 'assistant', 'content': json.dumps(answer)}}]})


ThreadingHTTPServer(('0.0.0.0', 8000), Handler).serve_forever()
