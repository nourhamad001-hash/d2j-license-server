"""Local license administration, activation and verification. Python standard library only.

This folder is the issuer's tool, not part of the client distribution.
The invoice application requires the separate activation integration update.
"""
from contextlib import contextmanager
from datetime import date, datetime, timezone
from pathlib import Path
import hashlib
import hmac
import secrets
import sqlite3
import uuid

ITERATIONS = 600_000


def now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def password_hash(password):
    if len(password) < 12 or len(password) > 1024:
        raise ValueError('Use an administrator password between 12 and 1024 characters.')
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), ITERATIONS).hex()
    return f'pbkdf2_sha256${ITERATIONS}${salt}${digest}'


def password_matches(password, stored):
    try:
        algorithm, iterations, salt, expected = stored.split('$')
        if algorithm != 'pbkdf2_sha256' or len(password) > 1024:
            return False
        actual = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), int(iterations)).hex()
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


class Store:
    def __init__(self, path):
        self.path = Path(path).resolve()

    @contextmanager
    def connection(self):
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA foreign_keys=ON')
        try:
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as c:
            c.executescript('''
                CREATE TABLE IF NOT EXISTS admins (
                    username TEXT PRIMARY KEY,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS licenses (
                    id TEXT PRIMARY KEY,
                    key_hash TEXT NOT NULL UNIQUE,
                    key_hint TEXT NOT NULL,
                    reference TEXT NOT NULL,
                    edition TEXT NOT NULL CHECK(edition='byo'),
                    status TEXT NOT NULL CHECK(status IN ('active','suspended','revoked')),
                    expires_on TEXT NOT NULL,
                    max_installations INTEGER NOT NULL CHECK(max_installations BETWEEN 1 AND 1000),
                    created_at TEXT NOT NULL,
                    created_by TEXT NOT NULL REFERENCES admins(username)
                );
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY,
                    license_id TEXT NOT NULL REFERENCES licenses(id),
                    administrator TEXT NOT NULL REFERENCES admins(username),
                    action TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS activations (
                    id TEXT PRIMARY KEY,
                    license_id TEXT NOT NULL REFERENCES licenses(id),
                    installation_id TEXT NOT NULL,
                    token_hash TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    UNIQUE(license_id, installation_id)
                );
            ''')

        # Existing issuer databases gain a company allowance without changing keys.
        with self.connection() as c:
            if 'max_companies' not in {r['name'] for r in c.execute('PRAGMA table_info(licenses)')}:
                c.execute('ALTER TABLE licenses ADD COLUMN max_companies INTEGER NOT NULL DEFAULT 3 CHECK(max_companies BETWEEN 1 AND 10000)')

    @staticmethod
    def company_limit(value):
        if isinstance(value, bool):
            raise ValueError('Maximum companies must be a whole number from 1 to 10000.')
        try:
            number = int(value)
        except (TypeError, ValueError):
            raise ValueError('Maximum companies must be a whole number from 1 to 10000.')
        if str(number) != str(value).strip() or not 1 <= number <= 10000:
            raise ValueError('Maximum companies must be a whole number from 1 to 10000.')
        return number

    def has_admin(self):
        with self.connection() as c:
            return c.execute('SELECT 1 FROM admins LIMIT 1').fetchone() is not None

    def set_admin(self, username, password):
        username = username.strip()
        if not username or len(username) > 100:
            raise ValueError('Administrator username must contain 1 to 100 characters.')
        encoded = password_hash(password)
        with self.connection() as c:
            c.execute('''INSERT INTO admins(username,password_hash,created_at) VALUES(?,?,?)
                         ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash''',
                      (username, encoded, now()))

    def authenticate(self, username, password):
        with self.connection() as c:
            row = c.execute('SELECT password_hash FROM admins WHERE username=?', (username,)).fetchone()
        if row is None:
            # Comparable password work for unknown usernames, without storing a default password.
            hashlib.pbkdf2_hmac('sha256', password[:1024].encode(), b'unknown-user-salt', ITERATIONS)
            return False
        return password_matches(password, row['password_hash'])

    @staticmethod
    def expiry(value):
        try:
            parsed = date.fromisoformat(value)
        except (ValueError, TypeError):
            raise ValueError('Choose an expiration date in YYYY-MM-DD format.')
        if parsed < datetime.now(timezone.utc).date():
            raise ValueError('The expiration date cannot be in the past.')
        return parsed.isoformat()

    def create_license(self, administrator, reference, expires_on, maximum=1, max_companies=3):
        max_companies = self.company_limit(max_companies)
        expires_on = self.expiry(expires_on)
        reference = reference.strip()
        if len(reference) > 120:
            raise ValueError('Internal reference must be at most 120 characters.')
        try:
            maximum = int(maximum)
        except (ValueError, TypeError):
            raise ValueError('Installation limit must be a whole number.')
        if not 1 <= maximum <= 1000:
            raise ValueError('Installation limit must be between 1 and 1000.')
        key = 'D2J-' + '-'.join(secrets.token_hex(4).upper() for _ in range(4))
        digest = hashlib.sha256(key.encode()).hexdigest()
        identifier = str(uuid.uuid4())
        with self.connection() as c:
            c.execute('''INSERT INTO licenses(id,key_hash,key_hint,reference,edition,status,expires_on,max_installations,created_at,created_by,max_companies) VALUES(?,?,?,?,?,?,?,?,?,?,?)''',
                      (identifier, digest, key[-8:], reference, 'byo', 'active', expires_on,
                       maximum, now(), administrator, max_companies))
            c.execute('INSERT INTO audit_log(license_id,administrator,action,detail,at) VALUES(?,?,?,?,?)',
                      (identifier, administrator, 'create', f'expiration={expires_on}; installations={maximum}; companies={max_companies}', now()))
        return identifier, key

    def list_licenses(self):
        with self.connection() as c:
            rows = [dict(r) for r in c.execute('''SELECT l.id,l.key_hint,l.reference,l.edition,l.status,l.expires_on,
                       l.max_installations,l.max_companies,l.created_at,l.created_by,
                       (SELECT count(*) FROM activations a WHERE a.license_id=l.id) AS activation_count
                       FROM licenses l ORDER BY l.created_at DESC,l.id''')]
        today = datetime.now(timezone.utc).date().isoformat()
        for row in rows:
            row['effective_status'] = 'expired' if row['status'] == 'active' and row['expires_on'] < today else row['status']
            row['activation_status'] = 'activated' if row['activation_count'] else 'not_activated'
            row['is_expired'] = row['expires_on'] < today
        return rows

    def get_license(self, identifier):
        return next((r for r in self.list_licenses() if r['id'] == identifier), None)

    def update_license(self, identifier, administrator, action, expiration=None):
        allowed = {'suspend': 'suspended', 'resume': 'active', 'revoke': 'revoked'}
        if action not in allowed and action != 'renew':
            raise ValueError('Unknown action.')
        if action == 'renew':
            expiration = self.expiry(expiration)
        with self.connection() as c:
            c.execute('BEGIN IMMEDIATE')
            row = c.execute('SELECT status,expires_on FROM licenses WHERE id=?', (identifier,)).fetchone()
            if not row:
                raise ValueError('License not found.')
            if row['status'] == 'revoked':
                raise ValueError('A revoked license cannot be restored. Generate a new key instead.')
            if action == 'resume' and row['status'] != 'suspended':
                raise ValueError('Only a suspended license can be resumed.')
            if action == 'suspend' and row['status'] == 'suspended':
                raise ValueError('License is already suspended.')
            if action == 'renew':
                if expiration <= row['expires_on']:
                    raise ValueError('Choose an expiration date later than the current expiration date.')
                c.execute('UPDATE licenses SET expires_on=? WHERE id=?', (expiration, identifier))
                detail = f'expiration={expiration}; status unchanged'
            else:
                c.execute('UPDATE licenses SET status=? WHERE id=?', (allowed[action], identifier))
                detail = f'status={allowed[action]}'
            c.execute('INSERT INTO audit_log(license_id,administrator,action,detail,at) VALUES(?,?,?,?,?)',
                      (identifier, administrator, action, detail, now()))

    def set_company_limit(self, identifier, administrator, maximum):
        maximum = self.company_limit(maximum)
        with self.connection() as c:
            c.execute('BEGIN IMMEDIATE')
            row=c.execute('SELECT max_companies,status FROM licenses WHERE id=?',(identifier,)).fetchone()
            if row is None:
                raise ValueError('License not found.')
            if row['status']=='revoked':
                raise ValueError('A revoked license cannot be edited.')
            c.execute('UPDATE licenses SET max_companies=? WHERE id=?',(maximum,identifier))
            c.execute('INSERT INTO audit_log(license_id,administrator,action,detail,at) VALUES(?,?,?,?,?)',
                      (identifier,administrator,'company_limit',f"companies={row['max_companies']} -> {maximum}",now()))

    def audit(self, identifier):
        with self.connection() as c:
            return [dict(r) for r in c.execute('SELECT administrator,action,detail,at FROM audit_log WHERE license_id=? ORDER BY id DESC', (identifier,))]

    @staticmethod
    def _valid_license(row):
        if row is None:
            raise ValueError('Invalid license or activation credential.')
        if row['status'] != 'active':
            raise ValueError('License is '+row['status']+'.')
        if row['expires_on'] < datetime.now(timezone.utc).date().isoformat():
            raise ValueError('License has expired.')

    def activate(self, key, installation_id):
        if not isinstance(key,str) or len(key)>200:
            raise ValueError('Invalid license key.')
        try:
            installation_id=str(uuid.UUID(installation_id))
        except (ValueError,TypeError,AttributeError):
            raise ValueError('Invalid installation ID.')
        digest=hashlib.sha256(key.strip().upper().encode()).hexdigest()
        with self.connection() as c:
            c.execute('BEGIN IMMEDIATE')
            row=c.execute('SELECT * FROM licenses WHERE key_hash=?',(digest,)).fetchone()
            self._valid_license(row)
            existing=c.execute('SELECT id FROM activations WHERE license_id=? AND installation_id=?',(row['id'],installation_id)).fetchone()
            count=c.execute('SELECT count(*) FROM activations WHERE license_id=?',(row['id'],)).fetchone()[0]
            if existing is None and count>=row['max_installations']:
                raise ValueError('Installation limit reached. Ask the license administrator to reset the previous installation.')
            token=secrets.token_urlsafe(32)
            token_hash=hashlib.sha256(token.encode()).hexdigest()
            if existing:
                c.execute('UPDATE activations SET token_hash=?,last_seen=? WHERE id=?',(token_hash,now(),existing['id']))
            else:
                c.execute('INSERT INTO activations VALUES(?,?,?,?,?,?)',(str(uuid.uuid4()),row['id'],installation_id,token_hash,now(),now()))
            return {'active':True,'license_id':row['id'],'expires_on':row['expires_on'],
                    'installation_id':installation_id,'activation_token':token,'max_companies':row['max_companies']}

    def verify(self, token, installation_id):
        try:
            installation_id=str(uuid.UUID(installation_id))
        except (ValueError,TypeError,AttributeError):
            raise ValueError('Invalid installation ID.')
        if not isinstance(token,str) or not token or len(token)>200:
            raise ValueError('Invalid activation credential.')
        with self.connection() as c:
            row=c.execute('''SELECT l.*,a.id as activation_id FROM activations a
                JOIN licenses l ON l.id=a.license_id
                WHERE a.token_hash=? AND a.installation_id=?''',
                (hashlib.sha256(token.encode()).hexdigest(),installation_id)).fetchone()
            self._valid_license(row)
            c.execute('UPDATE activations SET last_seen=? WHERE id=?',(now(),row['activation_id']))
            return {'active':True,'license_id':row['id'],'expires_on':row['expires_on'],'installation_id':installation_id,'max_companies':row['max_companies']}

    def activations(self, identifier):
        with self.connection() as c:
            return [dict(r) for r in c.execute('SELECT id,installation_id,created_at,last_seen FROM activations WHERE license_id=?',(identifier,))]

    def reset_activations(self, identifier, administrator):
        with self.connection() as c:
            c.execute('BEGIN IMMEDIATE')
            row = c.execute('SELECT status FROM licenses WHERE id=?',(identifier,)).fetchone()
            if row is None:
                raise ValueError('License not found.')
            if row['status'] == 'revoked':
                raise ValueError('A revoked license cannot be reset. Generate a new key instead.')
            count = c.execute('SELECT count(*) FROM activations WHERE license_id=?',(identifier,)).fetchone()[0]
            if not count:
                raise ValueError('There are no registered installations to reset.')
            c.execute('DELETE FROM activations WHERE license_id=?',(identifier,))
            c.execute('INSERT INTO audit_log(license_id,administrator,action,detail,at) VALUES(?,?,?,?,?)',
                      (identifier,administrator,'reset_activations','All previous activation tokens invalidated',now()))
