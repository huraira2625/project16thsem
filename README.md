# Project 16th Semester

Flask authentication application deployed on Vercel.

## Local development

1. Use Python 3.12.
2. Create and activate a virtual environment.
3. Install dependencies:

   ```bash
   python -m pip install -r requirements.txt
   ```

4. Set local secrets before starting the application:

   ```bash
   export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
   export SECURITY_PASSWORD_SALT="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
   ```

   On PowerShell, set these variables with `$env:SECRET_KEY` and
   `$env:SECURITY_PASSWORD_SALT` instead.

5. Initialize or update the local database:

   ```bash
   flask --app run.py db upgrade
   ```

6. Start the development server:

   ```bash
   python run.py
   ```

The local default database is `instance/dev_auth.db`. It is intentionally
ignored by Git and must not be used as Vercel production storage.

## Production configuration on Vercel

Configure these environment variables for the Production environment (and
Preview if preview deployments need database access):

- `DATABASE_URL`: connection URL for a managed PostgreSQL database.
- `SECRET_KEY`: a long, randomly generated secret, unique to this application.
- `SECURITY_PASSWORD_SALT`: a separate long, randomly generated secret.
- `PUBLIC_APP_URL`: trusted public origin used to construct verification and
  password-reset links. For this project the production default is
  `https://project16thsem.vercel.app`; set this explicitly if the production
  URL changes. Use the matching deployment URL in a Preview environment if
  preview email testing is required.

The application deliberately refuses to start on Vercel if the database URL
or either secret is missing. Do not use SQLite files under `/tmp` for
production data: serverless filesystems are ephemeral and are not shared
durable storage. Authentication email links are built from `PUBLIC_APP_URL`,
not from the incoming request Host header.

After provisioning the database, run the Alembic migration command against
the target database as a controlled release step:

```bash
flask --app run.py db upgrade
```

Do not run schema creation automatically when a serverless function starts.

## Email delivery

Verification and password-reset emails are sent through Resend. Configure:

- `RESEND_API_KEY`: a Resend API key with permission to send email.
- `MAIL_FROM`: the sender address authorized by Resend.

Resend's shared `onboarding@resend.dev` sender is intended for testing and
is restricted to permitted test recipients. Before opening registration or
password recovery to the public, verify a domain you control in Resend and
change `MAIL_FROM` to an address on that verified domain. A Vercel-provided
project URL does not give you DNS control over a sending domain.

Email tokens are signed, expire, and are never written to application logs.
Password-reset tokens are invalidated after a successful password change.

## Tests

Run the regression suite with:

```bash
python -m unittest discover -s tests -v
```

GitHub Actions runs the suite on pull requests and pushes to `main`.
