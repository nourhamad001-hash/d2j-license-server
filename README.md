> **Company/connection update:** read [the new guide](../COMPANIES_AND_MOBILE_SETUP.md) for company creation, limits and upgrading existing data.

# D2J license server administration

This folder belongs to the license issuer or product owner. It creates and manages license keys for the licensed invoice application. Ordinary licensed end users receive the invoice application and their key, not this server's administrator account or data.

The folder is fresh. No database, administrator, password, issued key, registration or activation token is shipped. On first use, the server creates a local SQLite database. It does not connect to the invoice application's PostgreSQL database.

## First start

Install Python 3.10 or later; Python 3.11 or later can be used for both components. No pip packages are required for this server.

Open a separate PowerShell terminal:

```powershell
cd "$env:USERPROFILE\Downloads\D2J_Client_Handover\03_License_Server"
Test-Path .\manage.py
py .\manage.py start
```

If Test-Path returns False, open the actual extracted folder containing manage.py. Windows may have created an extra nested folder. Keep the issuer in its own terminal; the invoice app runs separately on port 8000.

Choose an administrator username and password of at least 12 characters, then repeat the password. No characters appear while typing a hidden password. The account is created in `data\licenses.sqlite3`; the password is stored as a salted hash.

Open `http://127.0.0.1:9000/admin` and sign in. Use that exact local address when testing. Keep the server terminal open.

## Generate and deliver a key

1. In Create license, enter an optional internal reference. A client name is not required.
2. Choose an expiration date and the allowed installation count.
3. Click Generate license key.
4. Copy the full key when displayed and keep it in the issuer's approved secret store.
5. Deliver that key privately to the licensed application's administrator.

The full key is not stored in recoverable form. The dashboard later shows a key ending and license identifier. The software key is separate from the Anthropic API key; it activates the software and does not pay for AI usage.

## Activate the invoice application

Start the invoice app from `02_D2J_With_License` using its README. Its administrator signs in to the invoice app with its own company email/password and enters the license key on Activation. The client backend sends the key and installation ID to `/api/v1/activate`. It later sends its issued token and installation ID to `/api/v1/verify`.

No invoice content or Anthropic API key is required by these license APIs. The client retains installation/activation state under its private `storage\licensing` folder. Refresh the dashboard after successful activation to see Activated and the installation count.

## Manage licenses

| State or action | Meaning |
|---|---|
| Not activated | Key has no successful registered installation |
| Activated | Registration exists and license is otherwise valid |
| Expired | Inclusive UTC expiry date has passed |
| Suspended | Issuer has temporarily suspended use |
| Revoked | Issuer has permanently revoked this license |
| Resume | Removes suspension; does not change expiry or undo revocation |
| Extend expiry date | Updates expiry; does not remove suspension |
| Reset activation | Clears registered installations and invalidates their tokens; users must activate again with the same key |

Expiration, suspension and revocation take priority over the activation display. Registrations remain saved during suspension or expiry. Reset requires its dashboard confirmation; it does not delete invoice data. After permanent revocation, issue a new license if access is later authorized.

Allowed installations limits registrations, not browser tabs or individual staff accounts. Keep the existing installation identity when recovering the same installation. Do not copy saved activation state to create another licensed installation.

## Verification timing

The invoice application caches successful verification for five minutes per worker. A suspension, reset or revocation normally takes effect at the next checked request after that cache expires. Refreshing a page does not clear the process cache; restarting the invoice app forces a new check. It does not cancel already running processing.

During a temporary network/server failure only, an existing success can be reused for at most 15 minutes from the last successful verification and within expiry. An explicit denial clears the cache. A new process without a verified success has no outage grace. Client timeout is 2 seconds, with 30-second retry spacing during an outage. The issuer itself returns current state; this delay is client caching.

## Later starts and password reset

```powershell
cd "$env:USERPROFILE\Downloads\D2J_Client_Handover\03_License_Server"
py .\manage.py start
```

The same command preserves existing licenses. Stop with Ctrl+C before resetting the issuer administrator:

```powershell
py .\manage.py reset-admin
py .\manage.py start
```

This is separate from resetting an invoice-app user's email/password. Never paste passwords as PowerShell commands or include them in support logs.

## Back up and restore

Stop the issuer first, then copy its complete `data` folder to private backup storage. This folder contains license records, hashes and registered installations. Preserve it instead of creating a new issuer database on every start.

Restore the saved data folder into the same issuer installation while stopped. Keep a copy of the pre-restore folder rather than overwriting the only recovery source. Restart and confirm administrator sign-in, license counts and installation records. Sessions may need a fresh sign-in.

## Local service and deployment

This server binds to loopback only and is intended for local development and acceptance. `127.0.0.1` works only when issuer and invoice application run on the same computer. Remote use requires a separately prepared issuer deployment at a stable HTTPS address. Do not expose the local starter directly to the internet or assume changing client settings publishes the issuer.

The client's issuer base URL is in `02_D2J_With_License\d2j\license-settings.json`. Do not place a database password or API key in that file. Configure it only after the intended service is deployed. Editable source licensing is cooperative access control, not tamper-proof DRM.

For application installation, account imports, daily operation, payments and PostgreSQL recovery, read `..\README.md`. The package's Word guide provides a nontechnical explanation.
