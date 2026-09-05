# SecureShare v3

SecureShare v3 is a secure Flask file-sharing application with authentication, 2FA, AES-256-CBC encryption, protected share links, expiry/download limits, notifications, trash, and storage quotas.

## Vercel-ready architecture

The project keeps SQLite for local development and uses PostgreSQL when `DATABASE_URL` is configured. Vercel production storage is externalized to a private Supabase Storage bucket.

Large files are encrypted in the browser and uploaded directly to Supabase Storage using a short-lived signed upload URL. This avoids sending large file bodies through a Vercel Function. Downloads and previews use short-lived signed storage URLs and decrypt in the browser, so large files do not have to pass through the Vercel Function either.

Vercel Functions have a 4.5 MB request/response payload limit, so direct-to-storage uploads/downloads are required for the app's 100 MB file target.

## Required Vercel environment variables

```text
SECRET_KEY=
DATABASE_URL=
SUPABASE_URL=
SUPABASE_SERVICE_ROLE_KEY=
SUPABASE_BUCKET=secureshare
```

Optional email settings:

```text
MAIL_USERNAME=
MAIL_PASSWORD=
```

Never commit `.env` or real secrets.

## Supabase setup

1. Create a Supabase project.
2. Create a private Storage bucket named `secureshare` (or use the bucket name configured in `SUPABASE_BUCKET`).
3. Copy the project URL into `SUPABASE_URL`.
4. Copy the server-side service-role key into `SUPABASE_SERVICE_ROLE_KEY` in Vercel only. Never expose this key in browser JavaScript.
5. Use a PostgreSQL connection string for `DATABASE_URL`.

## Local development

```powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Without `DATABASE_URL`, local development uses `database/secureshare.db`.

## Vercel deployment

Push the project to GitHub and import the repository into Vercel. Add the environment variables above for Production/Preview as required, then deploy.

The project exposes a top-level `app` Flask WSGI application for Vercel's Python runtime.

## Important notes

- Do not upload `.env` to GitHub.
- Do not commit `venv/`, `.venv/`, `__pycache__/`, `.pyc`, or `.db` files.
- Keep the Supabase bucket private.
- The browser performs AES-256-CBC encryption before a production upload leaves the user's device.
