"""Administrator setup and local startup. No third-party dependencies."""
import argparse
import getpass
import os
from pathlib import Path
import sys
import webbrowser

from licensing import Store
from server import LicenseServer


def setup(store, reset=False):
    if store.has_admin() and not reset:
        print('Administrator already configured. Existing data preserved.')
        return
    # Render's deploy environment has no interactive terminal attached to the
    # running process, so first-boot admin creation falls back to env vars.
    env_user = os.environ.get('ADMIN_USERNAME')
    env_pass = os.environ.get('ADMIN_PASSWORD')
    if (not sys.stdin.isatty()) or (env_user and env_pass):
        if not (env_user and env_pass):
            raise ValueError(
                'No terminal attached and ADMIN_USERNAME/ADMIN_PASSWORD are not set. '
                'Set both as environment variables (Render: Environment tab) and redeploy.'
            )
        if len(env_pass) < 12:
            raise ValueError('ADMIN_PASSWORD must be at least 12 characters.')
        store.set_admin(env_user, env_pass)
        print(f'Administrator "{env_user}" saved from environment variables.')
        print('Remove ADMIN_PASSWORD from the environment after this first successful deploy.')
        return
    print('Create or reset your local license administrator account.')
    username = input('Administrator username [admin]: ').strip() or 'admin'
    password = getpass.getpass('Password (at least 12 characters): ')
    repeated = getpass.getpass('Repeat password: ')
    if password != repeated:
        raise ValueError('Passwords do not match. Run setup again.')
    store.set_admin(username,password)
    print('Administrator saved. Your password is stored as a salted hash.')


def main():
    if sys.version_info < (3,10):
        raise SystemExit('Python 3.10 or later is required.')
    os.umask(0o077)
    parser=argparse.ArgumentParser(description='D2J local license-generation starter')
    parser.add_argument('command',choices=['setup','reset-admin','serve','start'])
    parser.add_argument('--port',type=int,default=int(os.environ.get('PORT',9000)))
    parser.add_argument('--host',type=str,default=os.environ.get('HOST','127.0.0.1'))
    parser.add_argument('--open-browser',action='store_true',help='Open the dashboard after startup')
    parser.add_argument('--data-dir',type=Path,default=Path(os.environ.get('DATA_DIR',Path(__file__).resolve().parent/'data')))
    args=parser.parse_args()
    store=Store(args.data_dir/'licenses.sqlite3')
    store.initialize()
    if args.command in ('setup','reset-admin','start'):
        setup(store,reset=args.command=='reset-admin')
    if args.command in ('serve','start'):
        if not store.has_admin():
            raise ValueError('First run: python manage.py setup')
        if not 1024<=args.port<=65535:
            raise ValueError('Use a port between 1024 and 65535.')
        server=LicenseServer((args.host,args.port),store)
        print(f'Open http://{args.host}:{args.port}/admin')
        print('Local development only. Press Ctrl+C to stop.')
        print('Activation API ready: /api/v1/activate and /api/v1/verify')
        print('Keep this server running while testing invoice activation.')
        if args.open_browser:
            try:
                webbrowser.open(f'http://127.0.0.1:{args.port}/admin')
            except Exception:
                print('Open the dashboard address above in your browser.')
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print('\nStopped. Licenses remain saved in the data folder.')
        finally:
            server.server_close()


if __name__=='__main__':
    try:
        main()
    except (ValueError,OSError,EOFError) as ex:
        raise SystemExit(str(ex))
