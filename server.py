"""Loopback-only local admin UI. Do not expose this development server publicly."""
from datetime import date, datetime, timedelta, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from html import escape
from urllib.parse import parse_qs, urlsplit
import os
import secrets
import json
import threading
import time

# Extra hostnames (beyond loopback) allowed in the HTTP Host header, e.g. for
# a Render deployment: "d2j-license-server.onrender.com,accounting.aikitlb.tech"
ALLOWED_HOSTS = {h.strip().lower() for h in os.environ.get('ALLOWED_HOSTS', '').split(',') if h.strip()}


def esc(value):
    return escape(str(value), quote=True)


def display_status(license):
    status = license['effective_status']
    if status == 'active':
        return 'activated' if license['activation_count'] else 'not_activated'
    return status


def license_status(license):
    labels = {'activated': 'Activated', 'not_activated': 'Not activated', 'suspended': 'Suspended', 'expired': 'Expired', 'revoked': 'Revoked'}
    status = display_status(license)
    badge = f'<span class="pill {esc(status)}">{labels[status]}</span>'
    if license['is_expired'] and status not in ('expired', 'revoked'):
        badge += ' <span class="pill expired">Expired</span>'
    return badge


def action_form(identifier, csrf, action, label):
    return f'''<form class="inline" method="post" action="/admin/action">
    <input type="hidden" name="csrf" value="{esc(csrf)}">
    <input type="hidden" name="id" value="{esc(identifier)}">
    <input type="hidden" name="action" value="{esc(action)}">
    <button class="{'danger' if action=='revoke' else 'secondary'}">{esc(label)}</button></form>'''


STYLE = '''
body{margin:0;background:#f3f6fa;color:#172b45;font:16px/1.5 system-ui,sans-serif}
header{background:#122b48;color:white;padding:22px 5%;display:flex;justify-content:space-between;align-items:center}
main{max-width:1180px;margin:32px auto;padding:0 24px}h1,h2{line-height:1.2}h1{font-size:30px}
.card{background:white;border:1px solid #dce4ed;border-radius:12px;padding:26px;margin:20px 0}
.muted{color:#536579}.notice{background:#e8f4f1;border-left:4px solid #16806e;padding:16px;border-radius:6px}
label{display:block;font-weight:600;margin:16px 0 6px}input{font:inherit;padding:10px;border:1px solid #bac9d8;border-radius:6px;max-width:100%;box-sizing:border-box}
button,.button{background:#126f61;color:white;border:0;border-radius:6px;padding:11px 18px;font:inherit;cursor:pointer;text-decoration:none;display:inline-block}
.secondary{background:#e5ebf2;color:#203b59}.danger{background:#a63a3a}.inline{display:inline-block;margin:4px}
button:disabled{background:#edf0f4;color:#6a7482;cursor:not-allowed}.inline.button{margin:4px}
.wide{width:100%}.key{font-family:monospace;font-size:20px}.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:13px;border-bottom:1px solid #e0e7ef;vertical-align:top}th{background:#edf2f8}
.pill{display:inline-block;border-radius:20px;background:#e9eff6;padding:3px 10px;font-size:14px}.activated{background:#dcefe7}.revoked,.expired{background:#fae0df}.suspended{background:#fff0cc}
a{color:#126f61}.stats{display:flex;gap:18px;flex-wrap:wrap}.stats b{font-size:26px;display:block}.stats>div{background:white;padding:18px 28px;border-radius:8px;border:1px solid #dce4ed}small{font-size:13px}
'''


def page(title, body, user=None, csrf=''):
    logout = f'<form method="post" action="/logout"><input type="hidden" name="csrf" value="{esc(csrf)}"><button class="secondary">Sign out</button></form>' if user else ''
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{esc(title)} | D2J Licenses</title><style>{STYLE}</style></head>
    <body><header><div><b>D2J / License administration</b><br><small>Local development starter</small></div>{logout}</header><main>{body}</main></body></html>'''


class LicenseServer(ThreadingHTTPServer):
    daemon_threads = True
    def __init__(self, address, store):
        # Host restriction removed for Render deployment: Render terminates
        # HTTPS at its edge and proxies plain HTTP to this process on 0.0.0.0,
        # so binding to a non-loopback address here is expected in that setup.
        # Do not bind to 0.0.0.0 anywhere else (e.g. your own laptop/LAN).
        super().__init__(address, Handler)
        self.store = store
        self.sessions = {}
        self.attempts = {}
        self.guard = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    server_version = 'D2J-License-Local'

    def log_message(self, fmt, *args):
        # Request bodies, passwords and generated serial numbers are never logged.
        pass

    def respond(self, body='', status=200, location=None, cookie=None):
        self.send_response(status)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        # Same-origin form POSTs must retain their Origin header. A no-referrer
        # policy can make browsers send Origin: null for navigation requests,
        # which our deliberate same-origin check correctly rejects.
        self.send_header('Referrer-Policy', 'same-origin')
        self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        if location:
            self.send_header('Location', location)
        if cookie is not None:
            self.send_header('Set-Cookie', f'd2j_license_admin={cookie}; Path=/; HttpOnly; SameSite=Strict; Max-Age={3600 if cookie else 0}')
        encoded = body.encode('utf-8')
        self.send_header('Content-Length', str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def allowed_host(self):
        port = self.server.server_port
        host = self.headers.get('Host', '')
        if host in (f'127.0.0.1:{port}', f'localhost:{port}'):
            return True
        # Host header has no port for the standard HTTPS port (443), which is
        # what Render's proxy forwards as, so compare the bare hostname too.
        return host.lower().split(':')[0] in ALLOWED_HOSTS

    def session(self, create=False):
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get('Cookie', ''))
            key = cookie['d2j_license_admin'].value if 'd2j_license_admin' in cookie else ''
        except Exception:
            key = ''
        with self.server.guard:
            current = time.monotonic()
            for sid in list(self.server.sessions):
                if self.server.sessions[sid]['expires'] < current:
                    del self.server.sessions[sid]
            data = self.server.sessions.get(key)
            if data:
                return key, data
            if create:
                key = secrets.token_urlsafe(32)
                data = {'csrf': secrets.token_urlsafe(32), 'user': None, 'expires': current+3600}
                self.server.sessions[key] = data
                return key, data
        return '', None

    def do_GET(self):
        if not self.allowed_host():
            return self.respond('Invalid host.', 400)
        path = urlsplit(self.path).path
        if path == '/':
            return self.respond(status=303, location='/admin')
        sid, session = self.session(create=path == '/login')
        if path == '/login':
            body = '''<div class="card" style="max-width:440px;margin:60px auto"><h1>Administrator sign in</h1>
            <p class="muted">Use the administrator account you created in PowerShell.</p>
            <form method="post" action="/login">'''+f'<input type="hidden" name="csrf" value="{esc(session["csrf"])}">'+'''
            <label>Username</label><input class="wide" name="username" maxlength="100" autocomplete="username" required>
            <label>Password</label><input class="wide" type="password" name="password" maxlength="1024" autocomplete="current-password" required>
            <p><button>Sign in</button></p></form></div>'''
            return self.respond(page('Sign in', body), cookie=sid)
        if not session or not session['user']:
            return self.respond(status=303, location='/login')
        csrf, user = session['csrf'], session['user']
        if path == '/admin':
            rows = self.server.store.list_licenses()
            counts = {s: sum(display_status(r) == s for r in rows) for s in ('activated','not_activated','expired','suspended','revoked')}
            labels = {'activated':'Activated','not_activated':'Not activated','expired':'Expired','suspended':'Suspended','revoked':'Revoked'}
            stats = '<div class="stats">'+''.join(f'<div><b>{counts[s]}</b>{labels[s]}</div>' for s in counts)+'</div>'
            expiry = (datetime.now(timezone.utc).date()+timedelta(days=365)).isoformat()
            table = ''.join(f'''<tr><td>{esc(r['reference'] or 'No reference')}<br><small>{esc(r['id'])}</small></td>
            <td>{license_status(r)}</td><td>{esc(r['expires_on'])}</td>
            <td>Client supplies API</td><td>{r['max_companies']}</td><td>{r['activation_count']}/{r['max_installations']}</td><td><a href="/admin/licenses/{esc(r['id'])}">Manage</a></td></tr>''' for r in rows)
            body = f'''<h1>License dashboard</h1><p class="muted">Signed in as {esc(user)}. Create and manage keys for the client-API edition.</p>
            <div class="notice">Status becomes Activated after successful activation. Suspension, expiry and revocation take priority. Refresh this dashboard after activating the invoice application.</div>{stats}
            <div class="card"><h2>Create license</h2><form method="post" action="/admin/licenses">
            <input type="hidden" name="csrf" value="{esc(csrf)}">
            <input type="hidden" name="nonce" value="{esc(csrf)}">
            <label>Internal reference (optional; no client name required)</label><input name="reference" maxlength="120" placeholder="Example: License 001">
            <label>Expiration date (inclusive, UTC)</label><input name="expires_on" type="date" value="{expiry}" required>
            <label>Maximum companies per client installation</label><input name="max_companies" type="number" min="1" max="10000" value="3" required>
            <label>Allowed backend installations (normally 1)</label><input name="maximum" type="number" min="1" max="1000" value="1" required>
            <p><button>Generate license key</button></p></form></div>
            <div class="card"><h2>Licenses</h2><div class="scroll"><table><thead><tr><th>Reference / ID</th><th>Status</th><th>Expires</th><th>Edition</th><th>Max companies</th><th>Backend installations</th><th>Actions</th></tr></thead><tbody>{table or '<tr><td colspan="7">No licenses yet. Create your first key above.</td></tr>'}</tbody></table></div></div>'''
            return self.respond(page('Dashboard', body, user, csrf))
        if path.startswith('/admin/licenses/'):
            identifier = path.removeprefix('/admin/licenses/')
            confirming_reset = identifier.endswith('/reset')
            if confirming_reset:
                identifier = identifier.removesuffix('/reset')
            license = self.server.store.get_license(identifier)
            if not license:
                return self.respond(page('Not found','<h1>License not found</h1>',user,csrf),404)
            if confirming_reset:
                if license['status'] == 'revoked' or not license['activation_count']:
                    return self.respond(page('Reset unavailable', '<div class="card"><h1>Reset unavailable</h1><p>There is no reset available for this license.</p><a href="/admin">Back to dashboard</a></div>', user, csrf), 400)
                body = f'''<div class="card"><h1>Reset activation?</h1><p>License: {esc(license['reference'] or identifier)}</p>
                <p>This will disconnect all {license['activation_count']} registered installation(s). The client must activate again using the same license key. Invoice data will remain unchanged.</p>
                <p>The license status and expiration date will remain unchanged.</p>
                <form method="post" action="/admin/action"><input type="hidden" name="csrf" value="{esc(csrf)}">
                <input type="hidden" name="id" value="{esc(identifier)}"><input type="hidden" name="action" value="reset_activations">
                <input type="hidden" name="confirm_reset" value="yes"><button class="danger">Confirm reset activation</button>
                <a class="button secondary" href="/admin/licenses/{esc(identifier)}">Cancel</a></form></div>'''
                return self.respond(page('Confirm reset', body, user, csrf))
            forms = ''
            if license['status'] != 'revoked':
                action = 'resume' if license['status']=='suspended' else 'suspend'
                forms += action_form(identifier, csrf, action, action.title())
                if license['activation_count']:
                    forms += f'<a class="button secondary inline" href="/admin/licenses/{esc(identifier)}/reset">Reset activation</a>'
                else:
                    forms += '<button class="inline" disabled title="No installations are registered">Reset activation</button>'
                forms += action_form(identifier, csrf, 'revoke', 'Permanently revoke')
                minimum = (date.fromisoformat(license['expires_on'])+timedelta(days=1)).isoformat()
                suggested = max(minimum, (datetime.now(timezone.utc).date()+timedelta(days=365)).isoformat())
                forms += f'''<form method="post" action="/admin/action"><input type="hidden" name="csrf" value="{esc(csrf)}"><input type="hidden" name="id" value="{esc(identifier)}"><input type="hidden" name="action" value="renew"><label>New expiration date</label><input type="date" name="expires_on" min="{max(minimum,datetime.now(timezone.utc).date().isoformat())}" value="{suggested}" required> <button>Extend expiry date</button><p class="muted">Extending the date does not resume a suspended license.</p></form>'''
            registered = self.server.store.activations(identifier)
            activation_text = '<h2>Registered installations</h2>' + (''.join('<p>'+esc(a['installation_id'])+' · last checked '+esc(a['last_seen'])+'</p>' for a in registered) or '<p>None registered.</p>')
            forms += activation_text
            audit = ''.join(f'<tr><td>{esc(a["at"])}</td><td>{esc(a["administrator"])}</td><td>{esc(a["action"])}</td><td>{esc(a["detail"])}</td></tr>' for a in self.server.store.audit(identifier))
            if license['status'] != 'revoked':
                forms += f'''<form method="post" action="/admin/action"><input type="hidden" name="csrf" value="{esc(csrf)}"><input type="hidden" name="id" value="{esc(identifier)}"><input type="hidden" name="action" value="company_limit"><label>Maximum companies</label><input name="max_companies" type="number" min="1" max="10000" value="{license['max_companies']}" required><button>Save company allowance</button><p class="muted">Each client installation shares this allowance across its users. Reducing it does not delete companies; it blocks further creation at or above the limit.</p></form>'''
            body = f'''<a href="/admin">Back to dashboard</a><div class="card"><h1>{esc(license['reference'] or 'License details')}</h1><p>ID: {esc(identifier)}</p><p>Status: {license_status(license)}</p><p>Maximum companies: {license['max_companies']}</p><p>Backend installations: {license['activation_count']}/{license['max_installations']}</p><p>Expires: {esc(license['expires_on'])} (inclusive, UTC)</p><p class="muted">Registrations remain saved during suspension or expiry. Resume and renewal restore access only when the license is valid. Refresh to see the latest status.</p><p>Key ending: ...{esc(license['key_hint'])}. The full key is not stored and cannot be recovered.</p>{forms}</div>
            <div class="card"><h2>Audit history</h2><div class="scroll"><table><tr><th>Time (UTC)</th><th>Administrator</th><th>Action</th><th>Detail</th></tr>{audit}</table></div></div>'''
            return self.respond(page('Manage license',body,user,csrf))
        return self.respond('Not found.',404)

    def api_post(self):
        if self.headers.get('Origin'):
            return self.respond('Activation is a backend-to-backend API.',403)
        try:
            size=int(self.headers.get('Content-Length','0'))
            if not 0<size<=4096 or self.headers.get('Content-Type','').split(';')[0]!='application/json':
                raise ValueError('A small JSON object is required.')
            data=json.loads(self.rfile.read(size))
            if not isinstance(data,dict):
                raise ValueError('A JSON object is required.')
            # Separate per-address API limiter; all callers are loopback for this local starter.
            with self.server.guard:
                key='api:'+self.client_address[0]
                attempts=[t for t in self.server.attempts.get(key,[]) if t>time.monotonic()-60]
                if len(attempts)>=120:
                    return self.respond('Too many API requests. Retry later.',429)
                attempts.append(time.monotonic());self.server.attempts[key]=attempts
            if urlsplit(self.path).path=='/api/v1/activate':
                result=self.server.store.activate(data.get('license_key'),data.get('installation_id'))
            else:
                result=self.server.store.verify(data.get('activation_token'),data.get('installation_id'))
            body=json.dumps(result).encode()
            status=200
        except (ValueError,TypeError,UnicodeDecodeError) as ex:
            body=json.dumps({'active':False,'error':str(ex)}).encode();status=403
        self.send_response(status)
        self.send_header('Content-Type','application/json')
        self.send_header('Cache-Control','no-store')
        self.send_header('Content-Length',str(len(body)))
        self.end_headers();self.wfile.write(body)

    def do_POST(self):
        if not self.allowed_host():
            return self.respond('Invalid host.',400)
        if urlsplit(self.path).path in ('/api/v1/activate','/api/v1/verify'):
            return self.api_post()
        origin = self.headers.get('Origin')
        host = self.headers.get('Host','')
        if origin and origin not in (f'http://{host}', f'https://{host}'):
            return self.respond('Invalid origin.',403)
        try:
            size = int(self.headers.get('Content-Length','0'))
            if not 0 < size <= 16384:
                return self.respond('Invalid request size.',413)
            if self.headers.get('Content-Type','').split(';')[0] != 'application/x-www-form-urlencoded':
                return self.respond('Form data required.',415)
            raw = parse_qs(self.rfile.read(size).decode('utf-8'), keep_blank_values=True, max_num_fields=20)
            if any(len(v)!=1 for v in raw.values()):
                return self.respond('Duplicate form field.',400)
            form = {k:v[0] for k,v in raw.items()}
        except (ValueError, UnicodeDecodeError):
            return self.respond('Invalid form.',400)
        path = urlsplit(self.path).path
        sid, session = self.session()
        if not session or not secrets.compare_digest(session['csrf'],form.get('csrf','')):
            return self.respond('Session or form expired. Open /login again.',403)
        if path == '/login':
            ip = self.client_address[0]
            with self.server.guard:
                attempts = [t for t in self.server.attempts.get(ip,[]) if t > time.monotonic()-900]
                self.server.attempts[ip] = attempts
                if len(attempts) >= 10:
                    return self.respond('Too many login attempts. Try again in 15 minutes.',429)
                attempts.append(time.monotonic())
            username = form.get('username','').strip()
            if not self.server.store.authenticate(username, form.get('password','')):
                return self.respond(page('Sign in failed','<div class="card"><h1>Sign in failed</h1><p>Check your username and password.</p><a href="/login">Try again</a></div>'),401)
            with self.server.guard:
                self.server.attempts.pop(ip,None)
                self.server.sessions.pop(sid,None)
                sid = secrets.token_urlsafe(32)
                self.server.sessions[sid] = {'user':username,'csrf':secrets.token_urlsafe(32),'expires':time.monotonic()+3600}
            return self.respond(status=303,location='/admin',cookie=sid)
        if not session['user']:
            return self.respond('Sign in as administrator.',401)
        user, csrf = session['user'], session['csrf']
        if path == '/logout':
            with self.server.guard:
                self.server.sessions.pop(sid,None)
            return self.respond(status=303,location='/login',cookie='')
        try:
            if path == '/admin/licenses':
                # Consume one form nonce. A refreshed POST cannot generate a second key.
                with self.server.guard:
                    if not secrets.compare_digest(form.get('nonce',''),session['csrf']):
                        return self.respond('This creation form was already used. Return to the dashboard.',409)
                    session['csrf'] = secrets.token_urlsafe(32)
                identifier,key = self.server.store.create_license(user,form.get('reference',''),form.get('expires_on',''),form.get('maximum','1'),form.get('max_companies','3'))
                body = f'''<div class="card"><h1>License created</h1><p class="notice">Copy this key now. It is shown only in this response; the database stores its hash.</p><label>Serial number / license key</label><input class="wide key" readonly value="{esc(key)}" aria-label="License key"><p>Select the key and press Ctrl+C. Give it only to the intended client.</p><p>License ID: {esc(identifier)}</p><a class="button" href="/admin">Return to dashboard</a></div>'''
                return self.respond(page('License created',body,user,session['csrf']))
            if path == '/admin/action':
                identifier = form.get('id','')
                if form.get('action')=='reset_activations':
                    if form.get('confirm_reset') != 'yes':
                        raise ValueError('Open Reset activation and confirm before resetting.')
                    self.server.store.reset_activations(identifier,user)
                else:
                    if form.get('action')=='company_limit':
                        self.server.store.set_company_limit(identifier,user,form.get('max_companies'))
                    else:
                        self.server.store.update_license(identifier,user,form.get('action',''),form.get('expires_on'))
                return self.respond(status=303,location='/admin/licenses/'+identifier)
        except ValueError as error:
            return self.respond(page('Check input',f'<div class="card"><h1>Check your input</h1><p>{esc(error)}</p><a href="/admin">Return to dashboard</a></div>',user,session['csrf']),400)
        return self.respond('Not found.',404)
