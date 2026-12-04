import json
import ssl
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from tls_demo import password_record, request, server


class TLSTest(unittest.TestCase):
    def test_verified_exchange_and_denials(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            for name in ('server', 'other'):
                subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec',
                                '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1',
                                '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost',
                                '-keyout', str(p / (name + '.key')), '-out', str(p / (name + '.crt'))],
                               check=True, capture_output=True)
            users = {'demo': password_record('test-only password')}
            server_log, client_log = p / 'server.log', p / 'client.log'
            with server(('127.0.0.1', 0), p / 'server.crt', p / 'server.key', users, server_log) as app:
                thread = threading.Thread(target=app.serve_forever)
                thread.start()
                port = app.server_address[1]
                try:
                    with self.assertRaises(ssl.SSLCertVerificationError):
                        request('127.0.0.1', port, p / 'other.crt', 'demo', 'ignored', 'fixture', client_log)
                    for _ in range(2):
                        code, _ = request('127.0.0.1', port, p / 'server.crt', 'demo', 'wrong', 'fixture', client_log)
                        self.assertEqual(code, 401)
                    self.assertEqual(request('127.0.0.1', port, p / 'server.crt', 'demo',
                                             'test-only password', 'fixture', client_log), (200, {'echo': 'fixture'}))
                finally:
                    app.shutdown()
                    thread.join()
            events = [json.loads(line)['event'] for line in server_log.read_text().splitlines()]
            self.assertEqual(events.count('auth.fail'), 2)
            self.assertIn('echo.ok', events)
            self.assertIn('certificate.invalid', client_log.read_text())
