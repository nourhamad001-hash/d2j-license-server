D2J LICENSE SERVER

Read README.md in this folder for full issuer instructions.

Terminal start:
  cd "<actual path to this 03_License_Server folder>"
  py .\manage.py start

Open http://127.0.0.1:9000/admin and keep the terminal open.
Choose your own administrator on first start. Existing issuer data is preserved
on later starts. No issuer data, password or key is included in this package.
The issuer does not need PostgreSQL or third-party Python packages.

This folder is for the product owner/license issuer, not ordinary end users.
