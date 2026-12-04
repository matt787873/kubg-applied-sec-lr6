import argparse
import getpass
import hashlib
import hmac
import http.client
import json
import secrets
import ssl
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def record(path, event, **fields):
    with path.open('a', encoding='utf-8') as stream:
        stream.write(json.dumps(dict(ts=datetime.now(timezone.utc).isoformat(), event=event, **fields)) + '\n')


def password_record(password):
    salt = secrets.token_bytes(16)
    return {'salt': salt.hex(), 'hash': derive(password, salt).hex()}


def derive(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1)


class EchoHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        return

    def reply(self, code, result, event, **extra):
        record(self.server.events, event, code=code, ip=self.client_address[0], **extra)
        body = json.dumps(result).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if not 0 < size <= 16384:
                raise ValueError('Invalid size')
            request = json.loads(self.rfile.read(size))
            payload = request['message']
            user, password = request.get('user'), request.get('password')
            if not isinstance(payload, str) or not isinstance(user, str) or not isinstance(password, str):
                raise ValueError('Invalid input')
        except (ValueError, KeyError, TypeError, AttributeError):
            self.reply(400, {'error': 'invalid request'}, 'request.invalid')
            return
        if self.path != '/echo':
            self.reply(404, {'error': 'unknown path'}, 'request.missing')
            return
        account = self.server.users.get(user, self.server.dummy)
        correct = hmac.compare_digest(derive(password, bytes.fromhex(account['salt'])).hex(), account['hash'])
        if user not in self.server.users or not correct:
            self.reply(401, {'error': 'invalid credentials'}, 'auth.fail', user=user)
            return
        self.reply(200, {'echo': payload}, 'echo.ok', user=user, bytes=len(payload.encode()),
                   version=self.connection.version(), cipher=self.connection.cipher()[0])


class TLSServer(ThreadingHTTPServer):
    def get_request(self):
        raw, addr = super().get_request()
        try:
            raw.settimeout(4)
            encrypted = self.context.wrap_socket(raw, server_side=True)
            record(self.events, 'tls.ok', ip=addr[0], version=encrypted.version())
            return encrypted, addr
        except OSError as exc:
            raw.close()
            record(self.events, 'tls.fail', ip=addr[0], error=type(exc).__name__)
            raise


def server(addr, cert, key, users, events):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    instance = TLSServer(addr, EchoHandler)
    instance.context, instance.users, instance.events = context, users, Path(events)
    instance.dummy = password_record(secrets.token_hex(32))
    return instance


def request(host, port, ca, user, password, message, events):
    conn = http.client.HTTPSConnection(host, port, context=ssl.create_default_context(cafile=ca), timeout=5)
    try:
        conn.connect()
        record(events, 'tls.ok', host=host, version=conn.sock.version(), cipher=conn.sock.cipher()[0])
        conn.request('POST', '/echo', json.dumps(dict(user=user, password=password, message=message)),
                     {'Content-Type': 'application/json'})
        response = conn.getresponse()
        result = json.loads(response.read())
        record(events, 'response', code=response.status)
        return response.status, result
    except ssl.SSLCertVerificationError:
        record(events, 'certificate.invalid', host=host)
        raise
    except OSError as exc:
        record(events, 'connection.fail', host=host, error=type(exc).__name__)
        raise
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser()
    cmd = parser.add_subparsers(dest='action', required=True)
    user = cmd.add_parser('user')
    user.add_argument('name')
    user.add_argument('store', type=Path)
    serve = cmd.add_parser('server')
    serve.add_argument('cert')
    serve.add_argument('key')
    serve.add_argument('store', type=Path)
    send = cmd.add_parser('client')
    send.add_argument('ca')
    send.add_argument('name')
    send.add_argument('message')
    for sub, log in ((serve, 'server.jsonl'), (send, 'client.jsonl')):
        sub.add_argument('--host', default='127.0.0.1')
        sub.add_argument('--port', type=int, default=8443)
        sub.add_argument('--events', type=Path, default=Path(log))
    args = parser.parse_args()
    if args.action == 'user':
        password = getpass.getpass('Пароль: ')
        if len(password) < 12:
            parser.error('Пароль має містити щонайменше 12 символів')
        users = json.loads(args.store.read_text()) if args.store.exists() else {}
        users[args.name] = password_record(password)
        args.store.touch(mode=0o600)
        args.store.write_text(json.dumps(users))
    elif args.action == 'server':
        with server((args.host, args.port), args.cert, args.key, json.loads(args.store.read_text()), args.events) as srv:
            srv.serve_forever()
    else:
        print(request(args.host, args.port, args.ca, args.name, getpass.getpass('Пароль: '), args.message, args.events))


if __name__ == '__main__':
    main()
