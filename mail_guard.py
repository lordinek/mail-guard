"""Mail Guard: scan links in new emails with VirusTotal, quarantine the dangerous ones.

Usage:
  python mail_guard.py --test       # check IMAP login, VirusTotal key and Telegram, then exit
  python mail_guard.py --dry-run    # scan and report, never move mail
  python mail_guard.py              # live loop: dangerous mail goes to the quarantine folder
  python mail_guard.py --once       # one pass, then exit
Mail is never deleted, only moved. Alerts go to Telegram. Standard library only.
"""
import base64
import email
import imaplib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from email import policy
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATA = Path(os.environ.get("DATA_DIR", ROOT))   # state + log location (Docker: /data)
DATA.mkdir(parents=True, exist_ok=True)
STATE = DATA / "state.json"
LOG = DATA / "mail_guard.log"

VT = "https://www.virustotal.com/api/v3"
VT_GAP = 16.0         # free tier: 4 requests/minute
VT_DAILY = 450        # free tier: 500/day, keep a margin
URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.I)


def load_env():
    p = ROOT / ".env"
    if p.exists():
        for line in p.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def cfg(name, default=""):
    return os.environ.get(name, default)


def log(msg):
    line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}"
    print(line, flush=True)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def read_state():
    if STATE.exists():
        return json.loads(STATE.read_text(encoding="utf-8"))
    return {"uidvalidity": None, "last_uid": None, "cache": {}, "day": "", "count": 0}


def write_state(s):
    STATE.write_text(json.dumps(s, ensure_ascii=False), encoding="utf-8")


# ---------- notifications (Telegram) ----------
def notify(text):
    data = urllib.parse.urlencode({"chat_id": cfg("TG_CHAT"), "text": text[:3900],
                                   "disable_web_page_preview": "true"}).encode()
    try:
        urllib.request.urlopen(f"https://api.telegram.org/bot{cfg('TG_TOKEN')}/sendMessage",
                               data=data, timeout=20).read()
        return True
    except Exception as e:
        log(f"Telegram error: {e}")
        return False


def defang(u):
    """Make a link unclickable in notifications."""
    return u.replace("http", "hxxp", 1).replace(".", "[.]")


# ---------- link extraction ----------
class _Href(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag in ("a", "area"):
            for k, v in attrs:
                if k == "href" and v:
                    self.links.append(v.strip())


def extract_links(msg):
    found = []
    for part in msg.walk():
        ctype = part.get_content_type()
        if ctype not in ("text/plain", "text/html"):
            continue
        try:
            body = part.get_content()
        except Exception:
            continue
        if ctype == "text/html":
            h = _Href()
            try:
                h.feed(body)
            except Exception:
                pass
            found += [u for u in h.links if u.lower().startswith(("http://", "https://"))]
        found += URL_RE.findall(body)
    seen, out = set(), []
    for u in found:
        u = u.rstrip(".,;:!?")
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


# ---------- VirusTotal ----------
class _Rate:
    last = 0.0


def vt_request(path, data=None):
    wait = VT_GAP - (time.time() - _Rate.last)
    if wait > 0:
        time.sleep(wait)
    _Rate.last = time.time()
    req = urllib.request.Request(VT + path, data=data, headers={"x-apikey": cfg("VT_API_KEY")})
    return json.loads(urllib.request.urlopen(req, timeout=30).read())


def vt_check(url, state, submit_unknown):
    """-> (malicious, suspicious, status); status: ok | unknown | limit | error"""
    cache = state["cache"]
    if url in cache and time.time() - cache[url]["t"] < 6 * 3600:
        return cache[url]["m"], cache[url]["s"], "ok"
    today = time.strftime("%Y-%m-%d")
    if state["day"] != today:
        state["day"], state["count"] = today, 0
    if state["count"] >= VT_DAILY:
        return 0, 0, "limit"
    uid = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    try:
        state["count"] += 1
        d = vt_request(f"/urls/{uid}")
    except urllib.error.HTTPError as e:
        if e.code != 404:
            log(f"VirusTotal error {e.code} {defang(url)}")
            return 0, 0, "error"
        if not submit_unknown:
            return 0, 0, "unknown"
        try:
            state["count"] += 1
            r = vt_request("/urls", urllib.parse.urlencode({"url": url}).encode())
            aid = r["data"]["id"]
            for _ in range(6):
                state["count"] += 1
                a = vt_request(f"/analyses/{aid}")
                if a["data"]["attributes"]["status"] == "completed":
                    st = a["data"]["attributes"]["stats"]
                    m, s = st.get("malicious", 0), st.get("suspicious", 0)
                    cache[url] = {"m": m, "s": s, "t": time.time()}
                    return m, s, "ok"
            return 0, 0, "unknown"
        except Exception as e2:
            log(f"VirusTotal submit error {e2}")
            return 0, 0, "error"
    except Exception as e:
        log(f"VirusTotal error {e}")
        return 0, 0, "error"
    st = d["data"]["attributes"]["last_analysis_stats"]
    m, s = st.get("malicious", 0), st.get("suspicious", 0)
    cache[url] = {"m": m, "s": s, "t": time.time()}
    return m, s, "ok"


# ---------- IMAP ----------
def connect():
    M = imaplib.IMAP4_SSL(cfg("IMAP_HOST"), int(cfg("IMAP_PORT", "993")))
    M.login(cfg("IMAP_USER"), cfg("IMAP_PASS"))
    return M


def quarantine_folder(M):
    name = cfg("QUARANTINE_FOLDER", "Quarantine")
    for candidate in (name, "INBOX." + name):
        M.create(candidate)  # errors if it exists, harmless
        if M.select(candidate, readonly=True)[0] == "OK":
            return candidate
    raise RuntimeError("could not open the quarantine folder")


def move(M, uid, dest):
    if M.uid("MOVE", uid, dest)[0] == "OK":
        return
    M.uid("COPY", uid, dest)
    M.uid("STORE", uid, "+FLAGS", "(\\Deleted)")
    M.expunge()


def run_pass(dry):
    threshold = int(cfg("THRESHOLD", "2"))
    submit = cfg("SUBMIT_UNKNOWN", "1") == "1"
    per_mail = int(cfg("LINKS_PER_MAIL", "20"))
    state = read_state()
    M = connect()
    try:
        dest = quarantine_folder(M)
        M.select("INBOX")
        uv = M.response("UIDVALIDITY")[1][0].decode()
        _, data = M.uid("SEARCH", None, "ALL")
        uids = [int(x) for x in data[0].split()]
        if state["uidvalidity"] != uv or state["last_uid"] is None:
            state["uidvalidity"] = uv
            state["last_uid"] = max(uids) if uids else 0
            write_state(state)
            log(f"first run: baseline UID {state['last_uid']} (existing mail is not scanned)")
            return
        for u in [x for x in uids if x > state["last_uid"]]:
            _, m = M.uid("FETCH", str(u), "(BODY.PEEK[])")
            if not m or not isinstance(m[0], tuple):
                state["last_uid"] = u
                write_state(state)
                continue
            try:
                msg = email.message_from_bytes(m[0][1], policy=policy.default)
                sender, subject = str(msg.get("From", "?")), str(msg.get("Subject", "?"))
                links = extract_links(msg)
            except Exception as e:
                log(f"uid {u} could not be parsed, skipped: {e}")
                state["last_uid"] = u
                write_state(state)
                continue
            bad, skipped = [], 0
            for url in links[:per_mail]:
                mal, sus, status = vt_check(url, state, submit)
                if status == "ok" and (mal >= threshold or (mal >= 1 and sus >= 2)):
                    bad.append((url, mal, sus))
                elif status in ("limit", "error"):
                    skipped += 1
            skipped += max(0, len(links) - per_mail)
            log(f"uid {u} | {len(links)} links | dangerous {len(bad)} | skipped {skipped} | {subject[:50]}")
            if bad:
                lines = "\n".join(f"- {defang(x)} ({a} malicious, {b} suspicious)" for x, a, b in bad[:5])
                action = "DRY RUN: not moved" if dry else f"moved to {dest}"
                notify(f"Dangerous link found, {action}\nFrom: {sender}\nSubject: {subject}\n{lines}")
                if not dry:
                    M.select("INBOX")
                    move(M, str(u), dest)
            elif skipped:
                notify(f"{skipped} link(s) could not be scanned, mail left in place.\nFrom: {sender}\nSubject: {subject}")
            state["last_uid"] = u
            write_state(state)
    finally:
        try:
            M.logout()
        except Exception:
            pass


def self_test():
    ok = True
    try:
        M = connect()
        dest = quarantine_folder(M)
        M.logout()
        print(f"[ok] IMAP login works, quarantine folder: {dest}")
    except Exception as e:
        ok = False
        print(f"[FAIL] IMAP: {e}")
    try:
        urllib.request.urlopen(urllib.request.Request(
            VT + "/users/current", headers={"x-apikey": cfg("VT_API_KEY")}), timeout=20).read()
        print("[ok] VirusTotal key works")
    except Exception as e:
        ok = False
        print(f"[FAIL] VirusTotal: {e}")
    if notify("Mail Guard test message. If you can read this, alerts work."):
        print("[ok] Telegram test message sent, check your chat")
    else:
        ok = False
        print("[FAIL] Telegram: message not sent. Did you press Start in your bot's chat? Check TG_TOKEN and TG_CHAT.")
    return ok


def main():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # emoji in subjects must not crash logging
        except Exception:
            pass
    load_env()
    for k in ("IMAP_HOST", "IMAP_USER", "IMAP_PASS", "VT_API_KEY", "TG_TOKEN", "TG_CHAT"):
        if not cfg(k):
            sys.exit(f"Missing {k} in .env")
    if "--test" in sys.argv:
        sys.exit(0 if self_test() else 1)
    dry = "--dry-run" in sys.argv
    once = "--once" in sys.argv
    interval = int(cfg("POLL_SECONDS", "60"))
    log(f"started dry_run={dry}")
    while True:
        try:
            run_pass(dry)
        except Exception as e:
            log(f"pass error: {type(e).__name__}: {e}")
        if once:
            break
        time.sleep(interval)


if __name__ == "__main__":
    main()
