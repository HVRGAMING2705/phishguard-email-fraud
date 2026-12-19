# PhishGuard — Email Fraud Awareness and Phishing Detection System

A full-stack web mini-project that helps users recognise email fraud and
phishing: paste a suspicious email, link or sender and get a **0–100 risk
score** with a category breakdown and every red flag explained with
evidence. Includes six awareness modules, safety tips with a victim
recovery plan, an 8-question quiz, a report-a-scam draft builder, scan
history, and a Spam Lab that generates clearly-labelled `[TEST]` samples
for analysis only (never sent to anyone).

**Domain:** Full Stack Web Development. Detection is transparent,
weighted rules — no black-box model — so every point of a score can be
explained.

## Live demo

Frontend is deployed with GitHub Pages (see
`.github/workflows/pages.yml`): every checker, the Spam Lab, quiz and
history run client-side in the browser.

## Run locally (full stack)

Zero dependencies — Python 3.10+ standard library only.

```bash
python3 server.py          # http://127.0.0.1:8000
PORT=9000 python3 server.py
```

The backend serves `public/`, exposes the JSON API below, and persists
scan history + reports in SQLite (`phishguard.db`, git-ignored).

| Endpoint | Body | Purpose |
|---|---|---|
| `POST /api/scan/email` | `{subject, sender, body}` | Score an email |
| `POST /api/scan/url` | `{url}` | Score a link |
| `POST /api/scan/sender` | `{sender}` | Score a sender |
| `GET /api/history` | — | Recent scans from SQLite |
| `POST /api/report` | `{title, details, contact}` | Save a scam report |
| `GET /api/gmail/scan` | — | Score 20 recent Gmail inbox messages |

## Gmail inbox scan (optional, backend only)

The Gmail scan needs the backend running with **your own** OAuth
credentials — it cannot run on static hosting, and no credentials are
stored in this repository.

1. In Google Cloud Console, enable the Gmail API and create an OAuth
   client. Request only the read-only scope:
   `https://www.googleapis.com/auth/gmail.readonly`
2. Mint a refresh token for your account with that scope.
3. Export the credentials and start the server:

```bash
export GMAIL_CLIENT_ID=...
export GMAIL_CLIENT_SECRET=...
export GMAIL_REFRESH_TOKEN=...
python3 server.py
curl http://127.0.0.1:8000/api/gmail/scan
```

The integration only lists and reads messages. It never sends, deletes,
labels or modifies mail.

## Project structure

```
public/            Frontend (HTML/CSS/JS, no build step)
  index.html       Page shell
  style.css        Portfolio-style dark theme
  app.js           Checkers, Spam Lab, quiz, awareness, history
server.py          Backend: static hosting + JSON API + SQLite
detector.py        Rule-based scoring engine (shared logic with app.js)
gmail_client.py    Gmail API read-only client (env-var credentials)
tests/             Detector unit tests
.github/workflows/ GitHub Pages deployment
```

## Tests

```bash
python3 -m unittest discover tests
```

## How scoring works

Weighted red-flag rules across categories — urgency, credential requests,
money lures, generic greetings, threats, suspicious links, sender
impersonation, dangerous attachments. Email scoring also folds in the
link and sender sub-scores. Verdicts: 65+ likely phishing, 40+
suspicious, 18+ low risk, below that looks genuine.

## Limitations & future scope

- Rule-based detection can miss novel, well-written spear phishing and
  cannot verify SPF/DKIM/DMARC headers from pasted text.
- Future: header authentication checks, an ML classifier trained on
  labelled corpora, browser extension, and multi-language awareness.

## Safety note

Generated samples are labelled `[TEST]`, created locally for detector
analysis, and never sent. If you lost money to a scam, report it at
cybercrime.gov.in or call 1930.
