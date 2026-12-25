"""Loopback-only preview of the shared wish sky. Uses the Python standard library."""
import argparse
import hashlib
import json
import mimetypes
import os
import re
import shutil
import sqlite3
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

PROJECT = Path(__file__).resolve().parent
FILES = frozenset(['assets/channel.webp', 'assets/cinzel.woff2', 'assets/flight.js', 'assets/flight.webp', 'assets/fonts-OFL.txt', 'assets/heights.webp', 'assets/jade.mp3', 'assets/meshopt-LICENSE.txt', 'assets/meshopt.js', 'assets/muscles.js', 'assets/night-tall.webp', 'assets/night.webp', 'assets/pose-2.webp', 'assets/serif.woff2', 'assets/strings.mp3', 'assets/title.webp', 'assets/wind.mp3', 'assets/yinglong.js', 'index.html', 'style.css', 'wish.js', 'stars.json'])
WEB = PROJECT.parent / 'docs'
DATA = Path(os.environ.get('LOCALAPPDATA') or Path.home()) / 'Yinglong' / 'WishStarsDemo'
API = '/api/wishes'


def digest(key):
    if not isinstance(key, str) or not re.fullmatch('[a-f0-9]{48}', key):
        raise ValueError('ticket')
    return hashlib.sha256(key.encode('ascii')).hexdigest()


def printable(value, maximum, lines):
    if not isinstance(value, str) or len(value) > maximum or value.count('\n') >= lines:
        raise ValueError('size')
    if re.search(r'[\x00-\x09\x0b-\x1f\x7f\ud800-\udfff\u202a-\u202e\u2066-\u2069]', value):
        raise ValueError('controls')
    return value.strip()


def initialize(db):
    db.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db)) as con, con:
        con.execute('''CREATE TABLE IF NOT EXISTS wishes(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            token_hash TEXT NOT NULL UNIQUE,
            kind INTEGER NOT NULL CHECK(kind BETWEEN 0 AND 4),
            text TEXT NOT NULL,
            signature TEXT NOT NULL
        )''')


class Site(BaseHTTPRequestHandler):
    server_version = 'WishSky'
    sys_version = ''

    def log_message(self, fmt, *args):
        # A request, a signature and a withdrawal key need no access log.
        pass

    def respond(self, code, payload, content_type='application/json; charset=utf-8'):
        if not isinstance(payload, bytes):
            payload = json.dumps(payload, ensure_ascii=False).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(payload)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Wish-Sky', '1')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Cross-Origin-Resource-Policy', 'same-origin')
        self.send_header('X-Frame-Options', 'DENY')
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(payload)

    def dispatch(self):
        try:
            self.route()
        except (UnicodeError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
            self.respond(400, {'error': 'invalid_request'})
        except (sqlite3.Error, OSError):
            self.respond(503, {'error': 'unavailable'})

    def route(self):
        host = self.headers.get('Host', '')
        origin = self.headers.get('Origin')
        read = self.command in ('GET', 'HEAD')
        if host not in self.server.allowed or ((not read or origin) and origin != 'http://' + host):
            return self.respond(403, {'error': 'origin'})
        url = urlsplit(self.path)
        path = url.path
        if url.netloc or url.scheme:
            return self.respond(400, {'error': 'invalid_path'})
        if path == API and read:
            args = parse_qs(url.query, max_num_fields=3)
            limit = max(1, min(64, int(args.get('limit', ['24'])[0])))
            before = int(args.get('before', [2**63 - 1])[0])
            with closing(sqlite3.connect(self.server.db)) as con:
                con.row_factory = sqlite3.Row
                rows = con.execute('SELECT id,kind,text,signature FROM wishes WHERE id<? ORDER BY id DESC LIMIT ?',
                                   (before, limit + 1)).fetchall()
            return self.respond(200, {'items': [dict(r) for r in rows[:limit]],
                                      'next': rows[limit - 1]['id'] if len(rows) > limit else None})
        if path == API and self.command == 'POST':
            if self.headers.get_content_type() != 'application/json':
                return self.respond(415, {'error': 'json_required'})
            n = int(self.headers.get('Content-Length', '0'))
            if not 0 < n <= 8192 or self.headers.get('Transfer-Encoding'):
                return self.respond(413, {'error': 'invalid_size'})
            wish = json.loads(self.rfile.read(n).decode('utf-8'))
            if not isinstance(wish, dict) or wish.get('public') is not True:
                return self.respond(400, {'error': 'consent_required'})
            if set(wish) != {'public', 'kind', 'text', 'signature', 'ticket'}:
                raise ValueError('fields')
            key = digest(wish['ticket'])
            kind = wish['kind']
            text = printable(wish['text'], 48, 3)
            signature = printable(wish['signature'], 12, 1)
            if type(kind) is not int or not 0 <= kind < 5 or not text:
                raise ValueError('empty_wish')
            # Retrying a lost response must not create a second public star.
            with closing(sqlite3.connect(self.server.db)) as con, con:
                count = con.execute('''INSERT INTO wishes(token_hash,kind,text,signature) VALUES(?,?,?,?)
                    ON CONFLICT(token_hash) DO NOTHING''', (key, kind, text, signature)).rowcount
                row = con.execute('SELECT id,kind,text,signature FROM wishes WHERE token_hash=?', (key,)).fetchone()
            if row[1:] != (kind, text, signature):
                return self.respond(409, {'error': 'already_used'})
            return self.respond(201 if count else 200, {'id': row[0]})
        if self.command == 'DELETE' and re.fullmatch(r'/api/wishes/[1-9][0-9]*', path):
            auth = self.headers.get('Authorization', '')
            if not auth.startswith('Bearer '):
                return self.respond(403, {'error': 'key_required'})
            key = digest(auth[7:])
            with closing(sqlite3.connect(self.server.db)) as con, con:
                count = con.execute('DELETE FROM wishes WHERE id=? AND token_hash=?',
                                    (int(path.split('/')[-1]), key)).rowcount
            return self.respond(200, {'removed': True}) if count else self.respond(404, {'error': 'not_found'})
        name = 'index.html' if path == '/' else path.removeprefix('/')
        if not read or name not in FILES:
            return self.respond(404, {'error': 'not_found'})
        f = self.server.web / name
        if not f.is_file() or not f.resolve().is_relative_to(self.server.web):
            return self.respond(404, {'error': 'not_found'})
        kind = {'.js': 'application/javascript', '.woff2': 'font/woff2', '.webp': 'image/webp',
                '.css': 'text/css', '.html': 'text/html; charset=utf-8', '.mp3': 'audio/mpeg'}.get(f.suffix)
        return self.respond(200, f.read_bytes(), kind or mimetypes.guess_type(name)[0] or 'application/octet-stream')

    do_GET = do_HEAD = do_POST = do_DELETE = dispatch


def create(port, web=WEB, db=DATA / 'wishes.sqlite3'):
    web, db = web.resolve(), db.resolve()
    if db.is_relative_to(web) or not all((web / f).is_file() for f in FILES):
        raise ValueError('Keep the database separate from a complete website directory.')
    if db == DATA / 'wishes.sqlite3' and not db.exists():
        db.parent.mkdir(parents=True, exist_ok=True)
        with (PROJECT / 'wishes.sqlite3').open('rb') as source, db.open('xb') as dest:
            shutil.copyfileobj(source, dest)
    initialize(db)
    server = ThreadingHTTPServer(('127.0.0.1', port), Site)
    server.allowed = {f'{name}:{server.server_port}' for name in ['127.0.0.1', 'localhost']}
    server.db, server.web = db, web
    return server


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('--port', type=int, default=8177)
    cli.add_argument('--web', type=Path, default=WEB)
    cli.add_argument('--db', type=Path, default=DATA / 'wishes.sqlite3')
    args = cli.parse_args()
    with create(args.port, args.web, args.db) as app:
        print(f'http://127.0.0.1:{app.server_port}/', flush=True)
        try:
            app.serve_forever()
        except KeyboardInterrupt:
            pass
