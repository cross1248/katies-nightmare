# katies nightmare. - a hangout website made by katie herself

GitHub Pages serves the page. Supabase (free tier available) provides accounts, database, realtime, and file storage.

## Setup
1. Create a project at supabase.com.
2. Authentication -> Providers -> Email: turn OFF "Confirm email" (accounts use username + password, no real email).
3. SQL Editor: paste and run `supabase/schema.sql` (run it once).
4. Project Settings -> API: copy the Project URL and the `anon` public key into the top of `index.html`
   (`SUPABASE_URL`, `SUPABASE_ANON_KEY`). The anon key is meant to be public; the security rules in schema.sql protect the data. Never put the `service_role` key in this file.
5. Push this folder to a GitHub repo. Settings -> Pages -> Deploy from branch -> `main` / root.
6. Open your Pages URL, sign up, then make yourself admin in the SQL Editor:
   `update public.profiles set role = 'admin' where username = 'yourusername';`
7. Admins can then make other users mods from their profile card.

## Roles
- user: chat, upload, report, delete own messages
- mod: delete messages, pin, warn, mute, ban/unban, purge a user's messages, resolve reports, lock chat, slow mode, clear chat, view log
- admin: everything a mod can do, plus promote/demote mods. Mods cannot act on other mods or admins.
