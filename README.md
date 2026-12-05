<div align="center">
<img width="1200" height="475" alt="GHBanner" src="https://ai.google.dev/static/site-assets/images/share-ais-513315318.png" />
</div>

# Run and deploy your AI Studio app

This contains everything you need to run your app locally.

View your app in AI Studio: https://ai.studio/apps/4a5786e3-1de0-4bb0-a291-38be268309bd

## Run Locally

**Prerequisites:**  Node.js


1. Install dependencies:
   `npm install`
2. Set `VITE_SUPABASE_URL` and `VITE_SUPABASE_ANON_KEY` in `.env` to your Supabase project URL and publishable (anon) key.
3. Run the app:
   `npm run dev`

## Supabase authentication and roles

The unified login accepts a registered email or School ID and uses Supabase
email/password authentication. After sign-in, the app reads
`profiles.role` for the authenticated user's `auth.users.id`: `admin` opens `/admin`,
and `student` opens `/student`. Direct navigation to either dashboard is checked
against the authenticated role.

Public registration creates student accounts only. Passwords must contain at least
8 characters, an uppercase letter, a number, and a special character.
Sign-up collects a birthdate in `MM/DD/YYYY` format, validates that it is a real date
and not in the future, then stores it as `birth_date` (`YYYY-MM-DD`) in the Supabase
Auth user's metadata.

### Enable Gmail verification emails

The app requests a Supabase sign-up confirmation email and provides a resend option
on the login screen. To deliver those messages to users' Gmail inboxes:

1. In Supabase, open **Authentication → Providers → Email** and enable email
   confirmations.
2. Open **Authentication → SMTP Settings**, enable custom SMTP, and enter your
   Gmail address as the sender and SMTP username. Use `smtp.gmail.com` with port
   `465` (SSL) or `587` (STARTTLS), and generate a Google **App Password** for
   SMTP authentication. A normal Gmail password will not work.
3. In **Authentication → URL Configuration**, set the Site URL to your deployed
   app URL and add your local and deployed app URLs to the allowed redirect URLs
   (for example, `http://localhost:3000/**` and `https://your-domain.example/**`).
   The sign-up confirmation link redirects to the app's current origin.
4. If you customize the **Confirm signup** email template, keep its confirmation
   link (`{{ .ConfirmationURL }}`) intact.

Keep the Gmail App Password only in Supabase's SMTP settings. Do not put it in
`.env`, frontend code, or source control. The app's Supabase URL and publishable
key do not configure email delivery by themselves.

Run this SQL in the Supabase SQL Editor to create the role table, allow each user to
read only their own role, and assign new sign-ups the student role. The trigger never
grants admin access from user-supplied metadata.

```sql
create table if not exists public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  role text not null default 'student'
    check (role in ('admin', 'student'))
);

alter table public.profiles enable row level security;

drop policy if exists "Users can read their own profile" on public.profiles;
create policy "Users can read their own profile"
  on public.profiles
  for select
  to authenticated
  using ((select auth.uid()) = id);

create or replace function public.create_student_profile()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, role)
  values (new.id, 'student')
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists create_student_profile_after_signup on auth.users;
create trigger create_student_profile_after_signup
  after insert on auth.users
  for each row execute function public.create_student_profile();
```

For existing Supabase Auth accounts created before the trigger was installed, create
student profiles with this one-time backfill. Promote trusted admins separately using
the admin SQL below.

```sql
insert into public.profiles (id, role)
select id, 'student'
from auth.users
on conflict (id) do nothing;
```

### Create the default admin

1. In Supabase, open **Authentication → Users → Add user**.
2. Create and confirm `admin@campusborrow.edu` with password `Admin@12345`.
3. After the user is created, run this SQL in the SQL Editor to grant the admin role:

```sql
insert into public.profiles (id, role)
select id, 'admin'
from auth.users
where lower(email) = lower('admin@campusborrow.edu')
on conflict (id) do update
set role = excluded.role;
```

The SQL grants the role to an existing Supabase Auth user; it does not create an
Auth user or set its password. These are example credentials only. Change the password immediately and use a
unique, private address before deploying; never use the example password in production.
The client-side route guard controls dashboard navigation; enable row-level security
policies on application data tables as well to enforce data access in Supabase.
