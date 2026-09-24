# Carsthetix

Carsthetix is a mobile-first car-wash membership and operations app. The current V1 foundation uses Python's standard library and SQLite, so it runs without installing packages.

## Run locally

```sh
python3 app.py
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000). On its first launch, the server prints a one-time generated operator password for `admin@carsthetix.local`. Save that password; it is not stored in plaintext. To set your own initial admin email and password, set `CARSTHETIX_ADMIN_EMAIL` and `CARSTHETIX_ADMIN_PASSWORD` before the first launch. The database is created at `carsthetix.sqlite3`; set `CARSTHETIX_DB` to choose another location. Back up that database file to preserve app data.

The default operating setup is Tuesday–Sunday, 08:00–18:00, one active Gurgaon team, 60 minutes per wash, and a 60 minute transit reservation. No membership plan is preloaded: create plans in the operator dashboard so prices and credits remain an explicit business choice.

## Render deployment

The repository includes a Render Blueprint in `render.yaml`. Connect the repository in Render, provide `CARSTHETIX_ADMIN_EMAIL` and a new `CARSTHETIX_ADMIN_PASSWORD` when prompted, and deploy. The Blueprint runs the web service on a $7/month, 512 MB instance and attaches a 1 GB persistent disk (currently $0.25/month). Render's Hobby workspace has no monthly fee; outbound bandwidth or a separately purchased domain can add cost. Check Render's pricing page before deploying because rates can change.

The SQLite database is stored under `/var/data` on the persistent disk. Keep this service at one instance while it uses SQLite. The admin account is created on first boot from the two admin environment variables; changing those variables later does not reset an already-created password.

## What works

- Customer registration and login with server-side password hashing and HTTP-only session cookies, profile edits, password changes, and personal data export.
- Car registration, offline membership purchase requests, operator payment verification, membership activation, and credit ledger entries.
- Availability generated from the operating hours, team schedule, service and transit time, notice period, advance window, existing bookings, and blocked periods.
- Atomic booking/credit reservation, automatic team allocation, operator team override, cancellation with credit return, and completion tracking.
- Admin management for plans, service hours, booking rules, service area, multiple teams, holidays/blackout periods, customers, credit adjustments, and an operator activity log.
- Installable PWA shell with responsive customer and operator layouts.

## Scope note

The supplied requirements file ends mid-line in the membership-plan section (“Plan name / De”), so this implementation follows the requirements visible before that point. Email verification and password reset, account deletion requests, editing plan terms after creation, notifications, and production deployment hardening are not yet implemented. Plans and teams can be deactivated; customer data export and car/profile editing are available. The first-run admin credential output is suitable for local development; deploy behind HTTPS and replace the local defaults before using real customer data.
