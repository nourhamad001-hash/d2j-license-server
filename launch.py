"""Double-click launcher with a one-time existing-database import option."""
from pathlib import Path
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent


def import_database(source, destination):
    """Read the old database without modifying it; never overwrite saved data."""
    source=Path(source).expanduser().resolve()
    destination=Path(destination).resolve()
    if not source.is_file():
        raise ValueError('Choose the existing licenses.sqlite3 file from the old server data folder.')
    if source==destination or destination.exists():
        raise ValueError('This folder already has license data. No database was overwritten.')
    source_uri=source.as_uri()+'?mode=ro'
    with sqlite3.connect(source_uri,uri=True) as old:
        if old.execute('PRAGMA quick_check').fetchone()[0]!='ok':
            raise ValueError('The selected database failed its integrity check.')
        tables={r[0] for r in old.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {'admins','licenses','audit_log'}<=tables:
            raise ValueError('This is not a D2J license database.')
        if old.execute('SELECT count(*) FROM admins').fetchone()[0]<1:
            raise ValueError('The selected database has no administrator. Choose the server database you were using.')
        # Validate the columns used by this server, including older databases
        # where the activations table will be added during initialization.
        old.execute('SELECT username,password_hash,created_at FROM admins LIMIT 0')
        old.execute('SELECT id,key_hash,key_hint,reference,edition,status,expires_on,max_installations,created_at,created_by FROM licenses LIMIT 0')
        destination.parent.mkdir(parents=True,exist_ok=True)
        fd,name=tempfile.mkstemp(prefix='.license-import-',suffix='.sqlite3',dir=destination.parent)
        os.close(fd)
        temporary=Path(name)
        try:
            with sqlite3.connect(temporary) as new:
                old.backup(new)
                if new.execute('PRAGMA quick_check').fetchone()[0]!='ok':
                    raise ValueError('The imported database failed its integrity check.')
            # Exclusive creation refuses to replace a concurrently created database.
            created=False
            try:
                with destination.open('xb') as output:
                    created=True
                    with temporary.open('rb') as input_file:
                        shutil.copyfileobj(input_file,output)
            except BaseException:
                if created: destination.unlink(missing_ok=True)
                raise
        finally:
            temporary.unlink(missing_ok=True)


def select_database():
    try:
        import tkinter as tk
        from tkinter import filedialog
        window=tk.Tk(); window.withdraw()
        try:
            window.attributes('-topmost',True)
            return filedialog.askopenfilename(
                parent=window,title='Choose licenses.sqlite3 from your OLD license-server data folder',
                filetypes=[('License database','*.sqlite3'),('All files','*.*')])
        finally:
            window.destroy()
    except (ImportError, RuntimeError):
        pass
    except Exception:
        # A machine without a desktop can still import using a typed path.
        pass
    return input('Paste the full path of the OLD data\\licenses.sqlite3 file: ').strip().strip('"')


def main():
    if sys.version_info<(3,10):
        raise ValueError('Python 3.10 or later is required.')
    os.umask(0o077)
    print('D2J LICENSE SERVER - COMPLETE DASHBOARD EDITION')
    print('Folder:',ROOT)
    try:
        with socket.create_connection(('127.0.0.1',9000),timeout=0.5):
            raise ValueError('Port 9000 is already running. Stop the OLD license server with Ctrl+C, then double-click START.bat again.')
    except OSError:
        pass
    destination=ROOT/'data/licenses.sqlite3'
    if not destination.exists():
        print('\nFirst start in this folder. Choose an option:')
        print('1 - Import my existing administrator, licenses and activations (recommended).')
        print('2 - Start a NEW empty license database.')
        print('0 - Cancel.')
        choice=input('Enter 1, 2 or 0: ').strip()
        if choice=='1':
            print('Choose licenses.sqlite3 inside the OLD server data folder. The old server must be stopped.')
            source=select_database()
            if not source:
                print('Import cancelled. No new database was created.'); return
            import_database(source,destination)
            print('Existing database imported. Your old folder is unchanged.')
        elif choice=='2':
            print('Starting fresh. Old keys will not exist in this new database.')
        elif choice=='0':
            print('Cancelled. No database created.'); return
        else:
            raise ValueError('Choose 1, 2 or 0. Run START.bat again.')
    else:
        print('Using the saved license database in this folder.')
    code=subprocess.call([sys.executable,str(ROOT/'manage.py'),'start','--open-browser'],cwd=ROOT)
    if code: raise ValueError('The server did not start. Read the message above, then try again.')


if __name__=='__main__':
    try:
        main()
    except KeyboardInterrupt:
        print('\nStopped. Saved license data remains in this folder.')
    except (ValueError,OSError,sqlite3.Error,EOFError) as ex:
        print('\nSTOP:',str(ex)); raise SystemExit(1)
