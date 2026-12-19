"""Optional Gmail read-only integration.

Credentials come ONLY from environment variables — never commit them:
  GMAIL_CLIENT_ID, GMAIL_CLIENT_SECRET, GMAIL_REFRESH_TOKEN
Scope used when minting the refresh token must be read-only:
  https://www.googleapis.com/auth/gmail.readonly
This module only lists and reads messages. It never sends, deletes,
labels or modifies mail.
"""
import base64
import json
import os
import urllib.parse
import urllib.request

TOKEN_URL = "https://oauth2.googleapis.com/token"
API = "https://gmail.googleapis.com/gmail/v1/users/me"


def configured():
    return all(os.environ.get(k) for k in
               ("GMAIL_CLIENT_ID", "GMAIL_CLIENT_SECRET", "GMAIL_REFRESH_TOKEN"))


def _access_token():
    data = urllib.parse.urlencode({
        "client_id": os.environ["GMAIL_CLIENT_ID"],
        "client_secret": os.environ["GMAIL_CLIENT_SECRET"],
        "refresh_token": os.environ["GMAIL_REFRESH_TOKEN"],
        "grant_type": "refresh_token",
    }).encode()
    with urllib.request.urlopen(urllib.request.Request(TOKEN_URL, data=data), timeout=20) as r:
        return json.load(r)["access_token"]


def _get(path, token):
    req = urllib.request.Request(API + path,
                                 headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)


def _body(payload):
    if payload.get("mimeType") == "text/plain" and payload.get("body", {}).get("data"):
        return base64.urlsafe_b64decode(payload["body"]["data"] + "==").decode("utf-8", "replace")
    for part in payload.get("parts", []) or []:
        text = _body(part)
        if text:
            return text
    return ""


def fetch_recent(limit=20):
    """Return [{subject, sender, body}] for the most recent inbox messages."""
    token = _access_token()
    listing = _get(f"/messages?maxResults={int(limit)}&labelIds=INBOX", token)
    out = []
    for item in listing.get("messages", []):
        msg = _get(f"/messages/{item['id']}?format=full", token)
        headers = {h["name"].lower(): h["value"]
                   for h in msg.get("payload", {}).get("headers", [])}
        out.append({"subject": headers.get("subject", ""),
                    "sender": headers.get("from", ""),
                    "body": _body(msg.get("payload", {}))[:8000]})
    return out
