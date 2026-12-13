# Installing Supabase Doctor

There are two ways to run it:

- **[Part 1: CLI mode](#part-1--cli-mode)**: scan projects you can already reach with the Supabase CLI. Takes about 5 minutes. Nothing is deployed.
- **[Part 2: Hosted mode](#part-2--hosted-mode-connect-supabase)**: deploy a "Connect Supabase" backend so people can scan their own projects from a web page. Takes about 20 minutes.

## Requirements

| | Version | Check with |
|---|---|---|
| Node.js | 23.6 or newer (runs TypeScript directly; no build step) | `node --version` |
| Supabase CLI | 2.x | `supabase --version` |
| A Supabase account | any plan, including Free | — |

No `npm install` is needed. The project has no runtime dependencies.

```sh
git clone https://github.com/shivaraj-arch/supabase-doctor.git
cd supabase-doctor
npm test    # 6 tests against a synthetic project; no network or account needed
```

---

## Part 1 — CLI mode

### 1. Log in and link the project

```sh
supabase login
```

The Doctor runs its queries through `supabase db query --linked`, so it needs a folder linked to the project. Use your app's existing Supabase folder, or an empty one:

```sh
mkdir -p ~/doctor-link && cd ~/doctor-link
supabase init                                   # skip if the folder already has supabase/
supabase link --project-ref <project-ref>       # ref = the 20-letter ID in your dashboard URL
cd -                                            # back to supabase-doctor
```

### 2. Run the scan

```sh
node bin/doctor-local.ts \
  --workdir ~/doctor-link \
  --ref <project-ref> \
  --domain app.example.com \
  --cap-mb 500 \
  --out report.json
```

| Flag | Meaning | Default |
|---|---|---|
| `--workdir` | Folder where `supabase link` was run | `.` |
| `--ref` | Project ref to scan (**required**) | — |
| `--domain` | A website that uses this project. Repeat the flag for more than one site. Its JavaScript is checked for shipped keys, and tables readable with those keys are counted. | none |
| `--cap-mb` | Database size limit of your plan, in MB (Free = 500) | `500` |
| `--out` | Where to write the JSON report | `report.json` |

A summary is printed to the terminal and the full report is written to `--out`. `report*.json` files are git-ignored so you don't commit them by accident: they describe your project's weaknesses.

---

## Part 2 — Hosted mode (Connect Supabase)

In hosted mode, people click **Connect Supabase** on your web page and approve read access on Supabase's own consent screen. Then they pick a project and get a report. The backend is one Edge Function that holds no data.

```
 your web page ──/login──▶ Edge Function ──▶ Supabase consent screen
       ▲                         │                    │ user approves
       │   #session=<encrypted>  ◀──/callback (code)──┘
       │
       └──/api/projects, /api/scan (Authorization: Session <blob>) ──▶ Edge Function ──▶ Management API (read)
```

### 1. Create a hosting project

Create a **new, separate** Supabase project to host the backend. Keep it apart from your application's own project. The free plan is enough. Copy its **ref** from Project Settings → General.

The callback URL is then:

```
https://<hosting-ref>.supabase.co/functions/v1/doctor/callback
```

### 2. Create the OAuth app

In the Supabase dashboard, go to **Organization settings → OAuth Apps → Publish OAuth app**:

| Field | Value |
|---|---|
| Application name | Your app's name |
| Website URL | The page that hosts your front end |
| Authorization callback URLs | `https://<hosting-ref>.supabase.co/functions/v1/doctor/callback`<br>Optional, for local testing: `http://localhost:54321/functions/v1/doctor/callback` |
| Who approves access? | **Each member, for themselves** (recommended: a grant never exceeds what that person can already do) |
| Which projects can it reach? | **Let them choose** (recommended) |
| Permissions | **Read** on *Database management*, *Edge Functions* and *Projects*. **No access** on everything else. |

Both "Who approves access?" and "Which projects can it reach?" are **permanent** once you publish. Copy the **client ID** and **client secret**. The secret is shown only once.

### 3. Set the function's secrets

```sh
supabase secrets set --project-ref <hosting-ref> \
  DOCTOR_CLIENT_ID='<client id>' \
  DOCTOR_CLIENT_SECRET='<client secret>' \
  DOCTOR_SESSION_KEY="$(openssl rand -base64 48)" \
  DOCTOR_REDIRECT_URI='https://<hosting-ref>.supabase.co/functions/v1/doctor/callback' \
  DOCTOR_ALLOWED_ORIGINS='https://your-site.example'
```

| Variable | Purpose |
|---|---|
| `DOCTOR_CLIENT_ID` / `DOCTOR_CLIENT_SECRET` | The OAuth app's credentials |
| `DOCTOR_SESSION_KEY` | 32 characters or more. Encrypts the OAuth state cookie and the session blob held in the browser (AES-GCM). Changing it signs everyone out. |
| `DOCTOR_REDIRECT_URI` | Must match the callback URL registered in step 2 exactly |
| `DOCTOR_ALLOWED_ORIGINS` | Comma-separated origins of your front end. Only these origins can call the API or receive the post-login redirect. |

If any of these is missing, the function refuses every request with `503 not configured`.

### 4. Deploy

```sh
supabase functions deploy doctor --project-ref <hosting-ref> --use-api
```

`supabase/config.toml` sets `verify_jwt = false` for this function. That's intended: the browser is returning from Supabase's consent screen and carries no Supabase JWT, and the function does its own authentication with the encrypted session.

### 5. Check it

```sh
# Should answer 302 with a Location header pointing at api.supabase.com/v1/oauth/authorize?client_id=…
curl -s -o /dev/null -w "%{http_code} %{redirect_url}\n" \
  "https://<hosting-ref>.supabase.co/functions/v1/doctor/login?return=https://your-site.example/doctor/"
```

### 6. Connect your front end

With `API = https://<hosting-ref>.supabase.co/functions/v1/doctor`:

| Step | Request | Response |
|---|---|---|
| Sign in | Send the browser to `API/login?return=<your page URL>` | Supabase consent, then a redirect to `<your page>#session=<blob>`, or `#error=<code>` if the user cancelled |
| List projects | `GET API/api/projects` with header `Authorization: Session <blob>` | `{ "projects": [{ "ref", "name", "region", "status" }] }` |
| Scan | `POST API/api/scan` with the same header and body `{ "ref": "<20-letter ref>", "domains": ["app.example.com"] }` | The report JSON ([format](README.md#report-format)) |

Notes for the front end:
- Read the session blob from `location.hash`, then clear the hash with `history.replaceState`. Keep the blob in memory or in `sessionStorage`, never in `localStorage`.
- If a response includes an `x-doctor-session` header, the access token was refreshed. Replace your stored blob with the new value.
- Scans are limited to one per project every 20 seconds, with up to 5 domains per scan.
- Render every report value as text (`textContent`), never as HTML. Reports contain names and strings taken from the scanned project.

---

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `503 Supabase Doctor is not configured yet.` | A secret from step 3 is missing, or the session key is shorter than 32 characters. |
| `return URL not allowed` | The `return` page's origin isn't listed in `DOCTOR_ALLOWED_ORIGINS`. |
| `origin not allowed` (403) on `/api/*` | Same cause: add the front end's exact origin (scheme + host, no path). |
| Supabase shows `redirect_uri mismatch` | `DOCTOR_REDIRECT_URI` doesn't exactly match a callback URL on the OAuth app. |
| `sign-in expired, start again` | More than 10 minutes passed between clicking Connect and approving, or third-party cookies are blocked for the function's domain. |
| `Supabase refused access to this project…` (403 on scan) | The user didn't select that project when connecting, or a permission is missing. Reconnect and select the project. |
| CLI: `no JSON in CLI output` | Run `supabase link` in the `--workdir` folder, and check that `supabase login` is still valid. |
| Some sections empty, listed under `errors` | That part of the scan failed (for example `pg_cron` isn't installed). The rest of the report is still valid. |

## Revoking access

- **People who connected**: in the Supabase dashboard, open the organization settings and revoke the app from the list of authorized or connected apps.
- **Operators**: deleting the OAuth app, or rotating its client secret, invalidates every grant. Rotating `DOCTOR_SESSION_KEY` signs everyone out immediately.

## Uninstall

```sh
supabase functions delete doctor --project-ref <hosting-ref>
```

Then delete the OAuth app, and the hosting project if it has no other use.
