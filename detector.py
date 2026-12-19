"""Rule-based phishing detection engine for PhishGuard.

No machine learning, no external dependencies: transparent weighted rules,
each producing a red flag with evidence so the verdict can be explained
in a viva. Scores are 0-100.
"""
import re
from urllib.parse import urlparse

URGENCY = ["urgent", "immediately", "act now", "within 24 hours", "account suspended",
           "account will be closed", "verify now", "final warning", "limited time",
           "expires today", "action required", "deactivated", "blocked"]
CREDENTIAL = ["password", "otp", "one-time password", "pin", "cvv", "login credentials",
              "verify your account", "confirm your identity", "update your kyc",
              "bank details", "card number", "net banking"]
MONEY = ["you have won", "lottery", "prize", "claim your reward", "free gift",
         "refund", "cashback", "upi", "qr code", "scan to receive", "processing fee",
         "advance payment", "registration fee"]
GENERIC = ["dear customer", "dear user", "dear valued", "dear account holder", "dear sir/madam"]
THREAT = ["legal action", "police", "arrest", "court", "penalty", "fine will be charged"]
BRANDS = ["paypal", "amazon", "microsoft", "google", "apple", "netflix", "hdfc", "sbi",
          "icici", "axis", "paytm", "phonepe", "instagram", "facebook", "whatsapp"]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly", "is.gd", "shorturl.at"}
RISKY_TLD = {".xyz", ".top", ".click", ".loan", ".work", ".zip", ".mov", ".gq", ".tk", ".ml", ".cf"}


def _flag(category, points, title, evidence):
    return {"category": category, "points": points, "title": title, "evidence": evidence}


def _verdict(score):
    if score >= 65:
        return "Likely phishing"
    if score >= 40:
        return "Suspicious"
    if score >= 18:
        return "Low risk — stay alert"
    return "Looks genuine"


def _result(flags):
    cats = {}
    for f in flags:
        cats[f["category"]] = min(100, cats.get(f["category"], 0) + f["points"] * 2)
    score = min(100, sum(f["points"] for f in flags))
    return {"score": score, "verdict": _verdict(score),
            "categories": cats, "red_flags": flags}


def analyse_url(url):
    flags = []
    raw = (url or "").strip()
    if not raw:
        return _result([_flag("url", 0, "Empty URL", "Nothing was provided to analyse.")])
    parsed = urlparse(raw if "://" in raw else "http://" + raw)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https":
        flags.append(_flag("url", 12, "Not HTTPS", f"Scheme is '{parsed.scheme or 'missing'}', traffic is not encrypted."))
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        flags.append(_flag("url", 25, "Raw IP address host", f"Host {host} is an IP address, not a named domain."))
    if host in SHORTENERS:
        flags.append(_flag("url", 18, "URL shortener", f"{host} hides the real destination."))
    if "@" in parsed.netloc:
        flags.append(_flag("url", 25, "'@' in URL authority", "Everything before @ is ignored by browsers — classic disguise."))
    if "xn--" in host:
        flags.append(_flag("url", 22, "Punycode domain", "xn-- domains can imitate real brand names with look-alike letters."))
    for tld in RISKY_TLD:
        if host.endswith(tld):
            flags.append(_flag("url", 12, "High-abuse TLD", f"Domains ending {tld} are frequently used for throwaway scam sites."))
    labels = host.split(".")
    if len(labels) > 4:
        flags.append(_flag("url", 10, "Many subdomains", f"{host} stacks subdomains to look official."))
    if host.count("-") >= 3:
        flags.append(_flag("url", 8, "Many hyphens in domain", f"{host} uses {host.count('-')} hyphens, typical of impersonation domains."))
    for brand in BRANDS:
        if brand in host and not host.endswith(brand + ".com") and not host.endswith(brand + ".in"):
            flags.append(_flag("brand", 24, "Brand name in unofficial domain",
                               f"'{brand}' appears in {host}, which is not the brand's own domain."))
            break
    if re.search(r"(login|verify|secure|update|account|signin|kyc|otp)", parsed.path, re.I):
        flags.append(_flag("url", 10, "Credential-harvesting path",
                           f"Path '{parsed.path}' suggests a fake login/verification page."))
    if len(raw) > 90:
        flags.append(_flag("url", 6, "Very long URL", f"{len(raw)} characters — long URLs hide the real host."))
    if not flags:
        flags.append(_flag("url", 0, "No URL red flags", f"{host} shows no common phishing URL traits."))
    return _result(flags)


def analyse_sender(sender):
    flags = []
    raw = (sender or "").strip()
    m = re.search(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", raw)
    if not m:
        return _result([_flag("sender", 20, "No valid email address",
                              "Sender does not contain a parseable email address.")])
    domain = m.group(1).lower()
    local = raw.split("@")[0].lower()
    display = raw[:m.start()].strip(' "<').lower()
    free = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "rediffmail.com", "proton.me"}
    for brand in BRANDS:
        if brand in display or brand in local:
            if domain in free:
                flags.append(_flag("sender", 30, "Brand impersonation from free mail",
                                   f"Claims to be '{brand}' but sends from free provider {domain}."))
            elif not domain.endswith(brand + ".com") and not domain.endswith(brand + ".in"):
                flags.append(_flag("sender", 26, "Brand name, wrong domain",
                                   f"'{brand}' sender uses {domain}, not the official domain."))
            break
    if re.search(r"(support|security|alert|verify|noreply|no-reply|admin|helpdesk)", local) and domain in free:
        flags.append(_flag("sender", 16, "Official-sounding mailbox on free mail",
                           f"'{local}' at {domain} — real support teams use company domains."))
    if re.search(r"\d{4,}", local):
        flags.append(_flag("sender", 8, "Random digits in address", "Long digit runs suggest a throwaway account."))
    for tld in RISKY_TLD:
        if domain.endswith(tld):
            flags.append(_flag("sender", 12, "High-abuse TLD", f"Sender domain ends {tld}."))
    if domain.count("-") >= 2:
        flags.append(_flag("sender", 8, "Hyphen-stuffed domain", f"{domain} looks auto-generated."))
    if not flags:
        flags.append(_flag("sender", 0, "No sender red flags", f"{domain} shows no common impersonation traits."))
    return _result(flags)


def analyse_email(subject="", sender="", body=""):
    text = f"{subject}\n{body}".lower()
    flags = []
    for name, words, pts in [("urgency", URGENCY, 9), ("credential", CREDENTIAL, 11),
                             ("money", MONEY, 10), ("generic", GENERIC, 8), ("threat", THREAT, 10)]:
        hits = [w for w in words if w in text]
        for hit in hits[:3]:
            flags.append(_flag(name, pts, f"{name.title()} language", f"Found phrase: \"{hit}\"."))
    urls = re.findall(r"https?://[^\s\"'<>]+|www\.[^\s\"'<>]+", body or "")
    for url in urls[:3]:
        sub = analyse_url(url)
        if sub["score"] >= 18:
            flags.append(_flag("url", min(28, sub["score"] // 2), "Suspicious link in body",
                               f"{url} scored {sub['score']}/100 on its own."))
    if sender:
        sub = analyse_sender(sender)
        if sub["score"] >= 18:
            flags.append(_flag("sender", min(26, sub["score"] // 2), "Suspicious sender",
                               f"{sender} scored {sub['score']}/100 on its own."))
    if re.search(r"\b(click here|tap here|click the link|open the attachment)\b", text):
        flags.append(_flag("urgency", 8, "Pressure to click", "Generic 'click here' call to action."))
    if re.search(r"\.(exe|scr|bat|js|vbs|zip|rar|iso|img)\b", text):
        flags.append(_flag("attachment", 18, "Dangerous attachment type",
                           "Executable/archive attachment mentioned — a common malware carrier."))
    if not flags:
        flags.append(_flag("content", 0, "No content red flags",
                           "No urgency, credential, money or threat language found."))
    return _result(flags)
