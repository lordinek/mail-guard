"""Link Guard: checks the link under your mouse cursor on VirusTotal and shows the verdict next to it.

Run:      python link_guard.py   (or the packaged LinkGuard.exe)
Settings: config.json in %APPDATA%\\LinkGuard (exe) or next to this file (source)
"""
import base64
import ctypes
import json
import queue
import re
import sys
import threading
import time
import tkinter as tk
import os
import urllib.error
import urllib.request
import webbrowser
from ctypes import wintypes
from pathlib import Path

import pystray
import uiautomation as auto
from PIL import Image, ImageDraw, ImageTk

FROZEN = getattr(sys, "frozen", False)
HERE = Path(sys.executable).resolve().parent if FROZEN else Path(__file__).resolve().parent
DATA = Path(os.environ.get("APPDATA", str(HERE))) / "LinkGuard" if FROZEN else HERE
DATA.mkdir(parents=True, exist_ok=True)
CONFIG = DATA / "config.json"
CACHE = DATA / "cache.json"
KEY_URL = "https://www.virustotal.com/gui/my-apikey"
VT = "https://www.virustotal.com/api/v3"
CACHE_TTL = 24 * 3600
URL_RE = re.compile(r"^(https?://|www\.)\S+$", re.I)

DEFAULTS = {
    "mode": "both",           # "hover" | "hotkey" | "both"
    "hotkey": "ctrl+alt+l",   # press while the cursor is on a link (no link: checks the link on the clipboard)
    "hover_ms": 700,          # hover mode: check after the cursor rests on a link this long
    "threshold": 2,           # engines that must say "malicious" for a DANGEROUS verdict
    "submit_unknown": False,  # send links VirusTotal has never seen for scanning (URL becomes visible on VT)
    "hide_ms": 6000,
    "api_key": "",
}

# ---------------------------------------------------------------- ayar / onbellek


def load_json(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def save_json(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def load_cfg():
    cfg = dict(DEFAULTS)
    cfg.update(load_json(CONFIG, {}))
    cfg["mode"] = {"ikisi": "both", "tus": "hotkey"}.get(cfg["mode"], cfg["mode"])
    if not CONFIG.exists():
        save_json(CONFIG, cfg)
    return cfg


def find_api_key(cfg):
    if cfg.get("api_key"):
        return cfg["api_key"].strip()
    p = DATA / ".env"  # older versions kept the key here
    if p.exists():
        for line in p.read_text(encoding="utf-8").splitlines():
            if line.startswith("VT_API_KEY="):
                return line.split("=", 1)[1].strip().strip('"')
    return ""


# ---------------------------------------------------------------- VirusTotal


class Verdict:
    def __init__(self, level, text, detail=""):
        self.level, self.text, self.detail = level, text, detail  # level: ok|warn|bad|unk|err


class VT_Client:
    def __init__(self, cfg):
        self.cfg = cfg
        self.key = find_api_key(cfg)
        self.cache = load_json(CACHE, {})
        self.calls = []  # request times in the last 60 s (free limit: 4/min)
        self.lock = threading.Lock()

    def _req(self, path, data=None):
        req = urllib.request.Request(VT + path, data=data, headers={"x-apikey": self.key})
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read())

    def _slot(self):
        now = time.time()
        self.calls = [t for t in self.calls if now - t < 60]
        if len(self.calls) >= 4:
            return False
        self.calls.append(now)
        return True

    @staticmethod
    def _norm(url):
        url = url.strip()
        if url.lower().startswith("www."):
            url = "http://" + url
        return url

    def check(self, url):
        url = self._norm(url)
        if not self.key:
            return Verdict("err", "No API key", "Open Link Guard and paste your VirusTotal key")
        hit = self.cache.get(url)
        if hit and time.time() - hit["t"] < CACHE_TTL:
            return self._judge(hit["stats"])
        with self.lock:
            if not self._slot():
                return Verdict("err", "Rate limit reached", "Free keys allow 4 checks per minute. Wait a bit.")
            vid = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
            try:
                stats = self._req("/urls/" + vid)["data"]["attributes"]["last_analysis_stats"]
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    return self._unknown(url)
                if e.code == 429:
                    return Verdict("err", "Rate limit reached", "VirusTotal says too many requests")
                return Verdict("err", f"VirusTotal error {e.code}", "Check that your API key is correct" if e.code in (401, 403) else "")
            except Exception as e:
                return Verdict("err", "Connection error", str(e)[:60])
        self.cache[url] = {"t": time.time(), "stats": stats}
        save_json(CACHE, self.cache)
        return self._judge(stats)

    def _unknown(self, url):
        if not self.cfg["submit_unknown"]:
            return Verdict("unk", "Never seen by VirusTotal", "No verdict yet. Be careful.")
        try:
            self._req("/urls", data=("url=" + urllib.request.quote(url, safe="")).encode())
        except Exception:
            pass
        return Verdict("unk", "New link, scan requested", "Check again in 30 seconds")

    def _judge(self, s):
        mal, sus = s.get("malicious", 0), s.get("suspicious", 0)
        total = sum(s.values()) or 1
        detail = f"{mal} malicious, {sus} suspicious / {total} engines"
        if mal >= self.cfg["threshold"]:
            return Verdict("bad", "DANGEROUS", detail)
        if mal or sus:
            return Verdict("warn", "Suspicious", detail)
        return Verdict("ok", "Safe", detail)


# ---------------------------------------------------------------- imlecin altindaki link


def cursor_pos():
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return pt.x, pt.y


def _value(ctrl):
    try:
        p = ctrl.GetPattern(auto.PatternId.ValuePattern)
        return (p.Value or "").strip() if p else ""
    except Exception:
        return ""


def _url_from(ctrl):
    try:
        if ctrl.ControlTypeName == "HyperlinkControl":
            v = _value(ctrl)
            if URL_RE.match(v):
                return v
        name = (ctrl.Name or "").strip()
        if URL_RE.match(name):
            return name
    except Exception:
        pass
    return None


def url_under_cursor(x, y):
    try:
        ctrl = auto.ControlFromPoint(x, y)
    except Exception:
        return None
    for _ in range(4):  # link, ici metin ya da resim olabilir: birkac ust elemana bak
        if ctrl is None:
            break
        u = _url_from(ctrl)
        if u:
            return u
        try:
            ctrl = ctrl.GetParentControl()
        except Exception:
            break
    return None


def url_from_clipboard():
    try:
        r = tk._default_root.clipboard_get().strip()
        return r if URL_RE.match(r) else None
    except Exception:
        return None


# ---------------------------------------------------------------- balon (imlecin yaninda)

COLORS = {
    "ok": ("#14532d", "#bbf7d0"),
    "warn": ("#78350f", "#fde68a"),
    "bad": ("#7f1d1d", "#fecaca"),
    "unk": ("#1e293b", "#cbd5e1"),
    "err": ("#1e293b", "#cbd5e1"),
}
ICON = {"ok": "✔", "warn": "!", "bad": "✖", "unk": "?", "err": "•"}


class Bubble:
    def __init__(self, root):
        self.root = root
        self.win = tk.Toplevel(root)
        self.win.withdraw()
        self.win.overrideredirect(True)
        self.win.attributes("-topmost", True)
        self.win.attributes("-alpha", 0.96)
        self.frame = tk.Frame(self.win, padx=12, pady=8)
        self.frame.pack()
        self.title = tk.Label(self.frame, font=("Segoe UI Semibold", 11), anchor="w")
        self.title.pack(fill="x")
        self.sub = tk.Label(self.frame, font=("Segoe UI", 9), anchor="w")
        self.sub.pack(fill="x")
        self._timer = None
        self.win.update_idletasks()
        self._no_focus()

    def _no_focus(self):
        # tikla-gec: balon fareyi ve odagi calmasin
        hwnd = ctypes.windll.user32.GetParent(self.win.winfo_id()) or self.win.winfo_id()
        ex = ctypes.windll.user32.GetWindowLongW(hwnd, -20)
        ctypes.windll.user32.SetWindowLongW(hwnd, -20, ex | 0x80000 | 0x20 | 0x80 | 0x8000000)

    def show(self, level, title, sub, x, y, hide_ms):
        bg, fg = COLORS[level]
        for w in (self.frame, self.title, self.sub):
            w.configure(bg=bg)
        self.title.configure(text=f"{ICON[level]}  {title}", fg=fg)
        self.sub.configure(text=sub, fg=fg)
        self.win.update_idletasks()
        w, h = self.win.winfo_reqwidth(), self.win.winfo_reqheight()
        sw, sh = self.win.winfo_screenwidth(), self.win.winfo_screenheight()
        px = min(x + 18, sw - w - 8)
        py = min(y + 22, sh - h - 8)
        self.win.geometry(f"+{px}+{py}")
        self.win.deiconify()
        self.win.lift()
        if self._timer:
            self.root.after_cancel(self._timer)
        self._timer = self.root.after(hide_ms, self.hide)

    def hide(self):
        self.win.withdraw()


# ---------------------------------------------------------------- global kisayol

MODS = {"alt": 0x1, "ctrl": 0x2, "shift": 0x4, "win": 0x8}


def hotkey_thread(spec, q, stop):
    try:
        parts = [p.strip().lower() for p in spec.split("+")]
        mod = sum(MODS[p] for p in parts if p in MODS)
        key = [p for p in parts if p not in MODS][-1]
        vk = ord(key.upper()) if len(key) == 1 else {"f%d" % i: 0x6F + i for i in range(1, 13)}[key]
    except Exception:
        q.put(("hata", "Invalid hotkey: " + spec + "  (example: f8, ctrl+alt+v)"))
        return
    u = ctypes.windll.user32
    if not u.RegisterHotKey(None, 1, mod | 0x4000, vk):  # MOD_NOREPEAT
        q.put(("hata", "Hotkey is already used by another program: " + spec))
        return
    msg = wintypes.MSG()
    while not stop.is_set():
        if u.PeekMessageW(ctypes.byref(msg), None, 0x312, 0x312, 1):
            q.put(("tus", None))
        else:
            time.sleep(0.03)
    u.UnregisterHotKey(None, 1)


# ---------------------------------------------------------------- ayar penceresi


def pretty_hotkey(spec):
    return "+".join(p.upper() if len(p) > 1 and p[0] == "f" and p[1:].isdigit() else p.capitalize() for p in spec.split("+"))


def autostart_set(on):
    import winreg
    k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_SET_VALUE)
    try:
        if on:
            winreg.SetValueEx(k, "LinkGuard", 0, winreg.REG_SZ, f'"{sys.executable}" --tray')
        else:
            try:
                winreg.DeleteValue(k, "LinkGuard")
            except FileNotFoundError:
                pass
    finally:
        winreg.CloseKey(k)


def autostart_get():
    import winreg
    try:
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run")
        winreg.QueryValueEx(k, "LinkGuard")
        return True
    except OSError:
        return False


# ---- UI helpers: PIL-drawn (4x supersampled) shapes so edges are smooth

UI = {"bg": "#0A0E0D", "card": "#121917", "line": "#1F2A26", "field": "#0C1210", "fg": "#E6EEEA", "muted": "#7B8984",
      "acc": "#3DDC97", "acc_dk": "#04150E", "acc_bg": "#173226", "acc_ln": "#2A5C45", "warn": "#F5B74A", "bad": "#F26D6D"}
SS = 4


def rr_img(w, h, r, fill, outline=None, ow=1):
    im = Image.new("RGBA", (w * SS, h * SS), (0, 0, 0, 0))
    ImageDraw.Draw(im).rounded_rectangle([0, 0, w * SS - 1, h * SS - 1], r * SS, fill=fill, outline=outline, width=ow * SS if outline else 0)
    return ImageTk.PhotoImage(im.resize((w, h), Image.LANCZOS))


def toggle_img(on):
    w, h = 46, 26
    im = Image.new("RGBA", (w * SS, h * SS), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    d.rounded_rectangle([0, 0, w * SS - 1, h * SS - 1], h * SS // 2, fill=UI["acc"] if on else "#26312D")
    k = 20 * SS
    x = (w - 3) * SS - k if on else 3 * SS
    d.ellipse([x, 3 * SS, x + k, 3 * SS + k], fill=UI["acc_dk"] if on else "#8A9892")
    return ImageTk.PhotoImage(im.resize((w, h), Image.LANCZOS))


def shield_img(size):
    big = size * SS
    im = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    f = big / 64
    d.polygon([(32 * f, 3 * f), (58 * f, 13 * f), (54 * f, 40 * f), (32 * f, 61 * f), (10 * f, 40 * f), (6 * f, 13 * f)], fill=UI["acc"])
    d.line([(20 * f, 32 * f), (29 * f, 42 * f), (46 * f, 22 * f)], fill=UI["acc_dk"], width=int(6 * f), joint="curve")
    return ImageTk.PhotoImage(im.resize((size, size), Image.LANCZOS))


class Msg:
    """Tiny label stand-in: configure(text=, fg=) on a canvas text item."""

    def __init__(self, canvas, item):
        self.c, self.item = canvas, item

    def configure(self, text=None, fg=None, **_):
        if text is not None:
            self.c.itemconfigure(self.item, text=text)
        if fg is not None:
            self.c.itemconfigure(self.item, fill=fg)

    def cget(self, k):
        return self.c.itemcget(self.item, "text")


MODES = (("both", "Hover + hotkey"), ("hover", "Hover"), ("hotkey", "Hotkey"))


class Settings:
    W = 440

    def __init__(self, app):
        self.app = app
        c = app.cfg
        self.hotkey = c["hotkey"]
        self.mode_v = c["mode"]
        self.auto_v = autostart_get() if FROZEN else False
        self.recording = False
        self.imgs = {}
        w = self.win = tk.Toplevel(app.root)
        w.title("Link Guard")
        w.configure(bg=UI["bg"])
        w.resizable(False, False)
        self.icon = ImageTk.PhotoImage(tray_image())
        w.iconphoto(True, self.icon)
        self.H = 632 if FROZEN else 566
        sw, sh = w.winfo_screenwidth(), w.winfo_screenheight()
        w.geometry(f"{self.W}x{self.H}+{(sw - self.W) // 2}+{(sh - self.H) // 3}")
        self.cv = cv = tk.Canvas(w, width=self.W, height=self.H, bg=UI["bg"], highlightthickness=0, bd=0)
        cv.pack()
        try:  # dark title bar (Windows 10 20H1+ / 11)
            w.update_idletasks()
            hwnd = ctypes.windll.user32.GetParent(w.winfo_id())
            ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(ctypes.c_int(1)), 4)
        except Exception:
            pass
        self._build()
        w.protocol("WM_DELETE_WINDOW", self.close)
        self.front()

    def front(self):
        w = self.win
        w.deiconify()
        w.lift()
        w.attributes("-topmost", True)
        w.after(400, lambda: w.attributes("-topmost", False))
        w.focus_force()

    # ---- drawing helpers
    def _img(self, key, make):
        if key not in self.imgs:
            self.imgs[key] = make()
        return self.imgs[key]

    def _card(self, y, h):
        self.cv.create_image(24, y, anchor="nw", image=self._img(("card", h), lambda: rr_img(392, h, 14, UI["card"], UI["line"])))

    def _text(self, x, y, text, size=10, color=None, weight="", anchor="nw", **kw):
        return self.cv.create_text(x, y, text=text, anchor=anchor, fill=color or UI["fg"], font=("Segoe UI Semibold" if weight else "Segoe UI", size), **kw)

    def _hand(self, tag):
        self.cv.tag_bind(tag, "<Enter>", lambda e: self.cv.configure(cursor="hand2"))
        self.cv.tag_bind(tag, "<Leave>", lambda e: self.cv.configure(cursor=""))

    def _build(self):
        cv = self.cv
        # header
        cv.create_image(24, 22, anchor="nw", image=self._img("shield", lambda: shield_img(40)))
        self._text(76, 22, "Link Guard", 17, weight=1)
        self._text(76, 53, "Check a link before you click it", 9, UI["muted"])
        self.pill_bg = cv.create_image(416, 30, anchor="ne", image=self._img(("pill", "on"), lambda: rr_img(118, 26, 13, UI["acc_bg"], UI["acc_ln"])))
        self.pill_t = self._text(416 - 59, 43, "Protection on", 9, UI["acc"], weight=1, anchor="center")

        # key card
        y = 92
        self._card(y, 132)
        self._text(44, y + 14, "VirusTotal API key", 10, weight=1)
        cv.create_image(44, y + 40, anchor="nw", image=self._img("field", lambda: rr_img(352, 40, 10, UI["field"], UI["line"])))
        self.key = tk.Entry(self.win, show="\u2022", bg=UI["field"], fg=UI["fg"], insertbackground=UI["acc"], relief="flat", bd=0, highlightthickness=0, font=("Segoe UI", 10))
        self.key.insert(0, self.app.vt.key)
        cv.create_window(58, y + 60, anchor="w", window=self.key, width=268, height=22)
        self.key.bind("<KeyRelease>", lambda e: self._pill())
        self.show_t = self._text(382, y + 60, "Show", 9, UI["muted"], weight=1, anchor="e", tags="showbtn")
        cv.tag_bind("showbtn", "<Button-1>", lambda e: self._toggle_show())
        self._hand("showbtn")
        link = self._text(44, y + 94, "Get a free key", 9, UI["acc"], weight=1, tags="keylink")
        x1, y1, x2, y2 = cv.bbox(link)
        cv.create_line(x1, y2 - 1, x2, y2 - 1, fill=UI["acc"], tags="keylink")
        self._text(x2 + 8, y + 94, "needs a free VirusTotal account", 9, UI["muted"])
        cv.tag_bind("keylink", "<Button-1>", lambda e: webbrowser.open(KEY_URL))
        self._hand("keylink")

        # mode card
        y = 240
        self._card(y, 196)
        self._text(44, y + 14, "How to check a link", 10, weight=1)
        self.seg_y = y + 42
        self.caption_y = y + 92
        self.cap = self._text(44, self.caption_y, "", 9, UI["muted"], width=340)
        self.warn = self._text(44, y + 112, "", 9, UI["warn"], width=340)
        cv.create_line(44, y + 152, 396, y + 152, fill=UI["line"])
        self._text(44, y + 173, "Hotkey", 10, weight=1, anchor="w")
        self.chip = None
        self.hk_y = y + 173
        self.change_btn = None
        self._draw_modes()
        self._draw_hotkey()

        # autostart card
        y2 = 452
        if FROZEN:
            self._card(y2, 56)
            self._text(44, y2 + 28, "Start with Windows", 10, weight=1, anchor="w")
            self.tg = cv.create_image(396 - 16, y2 + 28, anchor="e", image=self._img(("tg", self.auto_v), lambda: toggle_img(self.auto_v)), tags="tgl")
            cv.tag_bind("tgl", "<Button-1>", lambda e: self._flip_auto())
            self._hand("tgl")
            y2 += 72

        # footer
        self._text(28, y2 + 2, "Only the link address is sent to VirusTotal.\nClosing this window keeps Link Guard running in the tray\n(near the clock). Quit it from the tray icon.", 8, UI["muted"])
        by = self.H - 62
        self.msg = Msg(cv, self._text(28, by + 20, "", 9, UI["acc"], weight=1, anchor="w"))
        self.save_n = self._img("save_n", lambda: rr_img(132, 42, 12, UI["acc"]))
        self.save_h = self._img("save_h", lambda: rr_img(132, 42, 12, "#5BE8AC"))
        self.save_i = cv.create_image(416, by, anchor="ne", image=self.save_n, tags="save")
        self._text(416 - 66, by + 21, "Save", 11, UI["acc_dk"], weight=1, anchor="center", tags="save")
        cv.tag_bind("save", "<Button-1>", lambda e: self.save())
        cv.tag_bind("save", "<Enter>", lambda e: (cv.itemconfigure(self.save_i, image=self.save_h), cv.configure(cursor="hand2")))
        cv.tag_bind("save", "<Leave>", lambda e: (cv.itemconfigure(self.save_i, image=self.save_n), cv.configure(cursor="")))
        self._pill()

    # ---- parts
    def _pill(self):
        has = bool(self.key.get().strip())
        key = ("pill", "on" if has else "off")
        img = self._img(key, lambda: rr_img(118, 26, 13, UI["acc_bg"], UI["acc_ln"]) if has else rr_img(118, 26, 13, "#33260F", "#6B5120"))
        self.cv.itemconfigure(self.pill_bg, image=img)
        self.cv.itemconfigure(self.pill_t, text="Protection on" if has else "API key needed", fill=UI["acc"] if has else UI["warn"])

    def _toggle_show(self):
        hidden = self.key.cget("show") != ""
        self.key.configure(show="" if hidden else "\u2022")
        self.cv.itemconfigure(self.show_t, text="Hide" if hidden else "Show")

    def _flip_auto(self):
        self.auto_v = not self.auto_v
        self.cv.itemconfigure(self.tg, image=self._img(("tg", self.auto_v), lambda: toggle_img(self.auto_v)))

    def _draw_modes(self):
        cv = self.cv
        cv.delete("seg")
        x0, y0, sw, sh = 44, self.seg_y, 352, 38
        cv.create_image(x0, y0, anchor="nw", image=self._img("track", lambda: rr_img(sw, sh, 10, UI["field"], UI["line"])), tags="seg")
        segw = (sw - 8) // 3
        for i, (val, label) in enumerate(MODES):
            sx = x0 + 4 + i * segw
            tag = f"seg{i}"
            on = val == self.mode_v
            if on:
                cv.create_image(sx, y0 + 4, anchor="nw", image=self._img(("segon", segw), lambda: rr_img(segw, sh - 8, 7, UI["acc_bg"], UI["acc_ln"])), tags=("seg", tag))
            cv.create_text(sx + segw // 2, y0 + sh // 2, text=label, fill=UI["acc"] if on else UI["muted"], font=("Segoe UI Semibold", 9), tags=("seg", tag))
            cv.create_rectangle(sx, y0 + 4, sx + segw, y0 + sh - 4, outline="", fill="", tags=("seg", tag))
            cv.tag_bind(tag, "<Button-1>", lambda e, v=val: self._set_mode(v))
            self._hand(tag)
        self._caption()

    def _caption(self):
        hk = pretty_hotkey(self.hotkey)
        txt = {"both": f"Rest the cursor on a link, or press {hk}.", "hover": "Rest the cursor on a link for a moment.", "hotkey": f"Point at a link and press {hk}."}[self.mode_v]
        self.cv.itemconfigure(self.cap, text=txt)
        warn = "Heads up: a free VirusTotal key allows 4 checks per minute. Moving over many links will use them up." if self.mode_v in ("both", "hover") else ""
        self.cv.itemconfigure(self.warn, text=warn)

    def _set_mode(self, v):
        self.mode_v = v
        self._draw_modes()

    def _draw_hotkey(self):
        cv = self.cv
        cv.delete("hk")
        label = "Press your keys..." if self.recording else pretty_hotkey(self.hotkey)
        cw = max(96, 18 + 8 * len(label))
        right = 396
        bw = 76
        cv.create_image(right, self.hk_y, anchor="e", image=self._img(("btn", bw), lambda: rr_img(bw, 32, 9, "#1A2420", UI["line"])), tags=("hk", "chg"))
        cv.create_text(right - bw // 2, self.hk_y, text="Cancel" if self.recording else "Change", fill=UI["fg"], font=("Segoe UI Semibold", 9), tags=("hk", "chg"))
        cv.tag_bind("chg", "<Button-1>", lambda e: self.cancel_record() if self.recording else self.record())
        self._hand("chg")
        cx = right - bw - 8
        col = UI["warn"] if self.recording else UI["fg"]
        cv.create_image(cx, self.hk_y, anchor="e", image=self._img(("chip", cw), lambda: rr_img(cw, 32, 9, UI["field"], UI["line"])), tags="hk")
        cv.create_text(cx - cw // 2, self.hk_y, text=label, fill=col, font=("Consolas", 10, "bold"), tags="hk")
        self._caption()

    # ---- hotkey capture
    def record(self):
        if self.recording:
            return
        self.recording = True
        self.msg.configure(text="", fg=UI["acc"])
        self._draw_hotkey()
        self.win.bind("<KeyPress>", self._on_key)
        self.win.focus_force()

    def cancel_record(self):
        self._end_record()
        self.msg.configure(text="", fg=UI["acc"])

    def _end_record(self):
        self.recording = False
        self.win.unbind("<KeyPress>")
        self._draw_hotkey()

    def _on_key(self, e):
        key = e.keysym.lower()
        if key in ("control_l", "control_r", "shift_l", "shift_r", "alt_l", "alt_r", "win_l", "win_r", "caps_lock"):
            return
        mods = [m for m, bit in (("ctrl", 0x4), ("alt", 0x20000), ("shift", 0x1)) if e.state & bit]
        isf = re.fullmatch(r"f([1-9]|1[0-2])", key)
        if not (isf or re.fullmatch(r"[a-z0-9]", key)):
            self.msg.configure(text="Use a letter, number or F1-F12", fg=UI["bad"])
            return "break"
        if not mods and not isf:
            self.msg.configure(text="Add Ctrl, Alt or Shift too", fg=UI["bad"])
            return "break"
        self.hotkey = "+".join(mods + [key])
        self.msg.configure(text="", fg=UI["acc"])
        self._end_record()
        return "break"

    def close(self):
        if self.recording:
            self._end_record()
        self.win.withdraw()  # keep running in the tray

    def save(self):
        a = self.app
        old_hk = a.cfg["hotkey"]
        a.cfg.update(mode=self.mode_v, api_key=self.key.get().strip(), hotkey=self.hotkey)
        a.vt.key = a.cfg["api_key"]
        save_json(CONFIG, a.cfg)
        if self.hotkey != old_hk:
            a.restart_hotkey()
        if FROZEN:
            try:
                autostart_set(self.auto_v)
            except OSError:
                pass
        self.msg.configure(text="Saved", fg=UI["acc"])
        self.win.after(900, self.close)


# ---------------------------------------------------------------- uygulama


def tray_image():
    im = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    d.polygon([(32, 4), (58, 14), (54, 40), (32, 60), (10, 40), (6, 14)], fill=(22, 163, 74, 255))
    d.line([(20, 32), (29, 42), (46, 22)], fill=(255, 255, 255, 255), width=6)
    return im


class App:
    def __init__(self):
        self.cfg = load_cfg()
        self.vt = VT_Client(self.cfg)
        self.q = queue.Queue()
        self.stop = threading.Event()
        self.root = tk.Tk()
        self.root.withdraw()
        self.bubble = Bubble(self.root)
        self.busy = False
        self.last_url = None
        self.last_pos = (0, 0)
        self.dwell_start = 0.0
        self.shown_for = None
        self.tray = None
        self.hk_stop = None
        self.settings = None

    def restart_hotkey(self):
        if self.hk_stop:
            self.hk_stop.set()
        self.hk_stop = threading.Event()
        threading.Thread(target=hotkey_thread, args=(self.cfg["hotkey"], self.q, self.hk_stop), daemon=True).start()

    def open_settings(self):
        if self.settings and self.settings.win.winfo_exists():
            self.settings.front()
            self.settings.msg.configure(text="")
            return
        self.settings = Settings(self)

    # --- arka plan: sorgu
    def lookup(self, url, pos):
        if self.busy:
            return
        self.busy = True
        self.q.put(("goster", (Verdict("unk", "Checking...", short(url)), pos)))

        def work():
            v = self.vt.check(url)
            self.q.put(("goster", (v, pos, url)))
            self.busy = False

        threading.Thread(target=work, daemon=True).start()

    def show(self, v, pos, url=None):
        sub = v.detail or ""
        if url:
            sub = (sub + "\n" if sub else "") + short(url)
            self.shown_for = url
        self.bubble.show(v.level, v.text, sub, pos[0], pos[1], self.cfg["hide_ms"])

    # --- hover dongusu
    def poll(self):
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == "goster":
                    self.show(*payload)
                elif kind == "tus":
                    self.on_hotkey()
                elif kind == "ayar":
                    self.open_settings()
                elif kind == "hata":
                    self.bubble.show("err", "Hotkey problem", payload, *cursor_pos(), 6000)
        except queue.Empty:
            pass
        if self.cfg["mode"] in ("hover", "both") and not self.busy:
            self.hover_tick()
        self.root.after(250, self.poll)

    def hover_tick(self):
        x, y = cursor_pos()
        moved = abs(x - self.last_pos[0]) + abs(y - self.last_pos[1]) > 6
        self.last_pos = (x, y)
        if moved:
            self.dwell_start = time.time()
            if self.shown_for:
                self.bubble.hide()
                self.shown_for = None
            return
        if self.shown_for or time.time() - self.dwell_start < self.cfg["hover_ms"] / 1000:
            return
        self.dwell_start = float("inf")  # do not retrigger while the cursor stays still
        threading.Thread(target=self._hover_probe, args=(x, y), daemon=True).start()

    def _hover_probe(self, x, y):
        with auto.UIAutomationInitializerInThread():
            url = url_under_cursor(x, y)
        if url:
            self.root.after(0, self.lookup, url, (x, y))

    # --- tus
    def on_hotkey(self):
        x, y = cursor_pos()

        def work():
            with auto.UIAutomationInitializerInThread():
                url = url_under_cursor(x, y)
            url = url or url_from_clipboard()
            if url:
                self.root.after(0, self.lookup, url, (x, y))
            else:
                self.q.put(("goster", (Verdict("unk", "No link found", "Put the cursor on a link and try again"), (x, y))))

        threading.Thread(target=work, daemon=True).start()

    # --- tray
    def set_mode(self, mode):
        self.cfg["mode"] = mode
        save_json(CONFIG, self.cfg)

    def build_tray(self):
        def radio(mode, label):
            return pystray.MenuItem(label, lambda *_: self.set_mode(mode), checked=lambda _: self.cfg["mode"] == mode, radio=True)

        menu = pystray.Menu(
            pystray.MenuItem("Open Link Guard", lambda *_: self.q.put(("ayar", None)), default=True),
            pystray.Menu.SEPARATOR,
            radio("both", "Hover or hotkey"),
            radio("hover", "Hover only"),
            radio("hotkey", "Hotkey only"),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Quit", lambda *_: self.quit()),
        )
        self.tray = pystray.Icon("link_guard", tray_image(), "Link Guard", menu)
        self.tray.run_detached()

    def quit(self):
        self.stop.set()
        if self.hk_stop:
            self.hk_stop.set()
        if self.tray:
            self.tray.stop()
        self.root.after(0, self.root.destroy)

    def run(self):
        self.restart_hotkey()
        self.build_tray()
        if "--tray" not in sys.argv or not self.vt.key:  # autostart launches hidden unless the key is missing
            self.q.put(("ayar", None))
        self.root.after(250, self.poll)
        self.root.mainloop()


def short(u, n=56):
    u = u.strip()
    return u if len(u) <= n else u[: n - 1] + "…"


if __name__ == "__main__":
    if "--test" in sys.argv:  # komut satirindan tek link kontrolu
        c = load_cfg()
        v = VT_Client(c).check(sys.argv[sys.argv.index("--test") + 1])
        print(v.level, v.text, v.detail)
    else:
        mutex = ctypes.windll.kernel32.CreateMutexW(None, False, "LinkGuard_single_instance")
        if ctypes.windll.kernel32.GetLastError() == 183:  # already running
            ctypes.windll.user32.MessageBoxW(None, "Link Guard is already running.\nLook for its icon in the system tray (near the clock).", "Link Guard", 0x40)
            sys.exit(0)
        App().run()
