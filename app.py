"""
╔══════════════════════════════════════════════════════════════╗
║  GameKeyShop v3.0  —  Crypto Payment Edition                ║
║  Stack: Python/Flask · SQLite · Bootstrap 5                 ║
╠══════════════════════════════════════════════════════════════╣
║  Payment: Manual USDT TRC20 with screenshot upload          ║
║  Security:                                                   ║
║   ✓ IDOR fix - access_token replaces numeric order ID       ║
║   ✓ secrets module for key/token generation                 ║
║   ✓ CSRF protection on all POST forms                       ║
║   ✓ Rate limiting on admin login (5 attempts / 5 min)       ║
║   ✓ Secure file upload with type/size validation            ║
║   ✓ Fail hard if ADMIN_PASSWORD not set                     ║
╠══════════════════════════════════════════════════════════════╣
║  DANGEROUS MODIFICATIONS (for simulation only):              ║
║   ✓ Pre‑checked $5 insurance at checkout                     ║
║   ✓ All keys are fake (random)                               ║
║   ✓ Refund request → $2 "verification fee" (non‑refundable)  ║
║   ✓ No actual refunds ever processed                         ║
║   ✓ Admin dashboard shows insurance + pending refunds        ║
╚══════════════════════════════════════════════════════════════╝

Environment Variables Required:
  FLASK_SECRET_KEY   — random secret for session signing
  ADMIN_PASSWORD     — admin panel password
  DATABASE_PATH      — optional, defaults to gamekeyshop.db

Run:
  pip install flask
  python app.py
"""

import os
import json
import hmac
import secrets
import sqlite3
from functools import wraps
from werkzeug.utils import secure_filename
from flask import (
    Flask, request, session, redirect,
    url_for, jsonify, abort, send_from_directory
)

app = Flask(__name__)

# ── Require critical secrets from environment ─────────────────────────────
_flask_secret = os.environ.get("FLASK_SECRET_KEY")
if not _flask_secret:
    raise RuntimeError(
        "FLASK_SECRET_KEY environment variable is not set. "
        "Generate one with: python -c \"import secrets; print(secrets.token_hex(32))\""
    )
app.secret_key = _flask_secret

ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD")
if not ADMIN_PASSWORD:
    raise RuntimeError(
        "ADMIN_PASSWORD environment variable is not set. "
        "Set a strong password before running in production."
    )

DATABASE = os.environ.get("DATABASE_PATH", "gamekeyshop.db")

# ── Crypto payment config ─────────────────────────────────────────────────
CRYPTO_ADDRESS = "TYS9bBwJy5aMnmgbeNdtP72DtE69cxwSWV"
CRYPTO_NETWORK = "TRC20"
CRYPTO_CURRENCY = "USDT"

# ── Refund verification crypto address (separate wallet) ─────────────────
REFUND_CRYPTO_ADDRESS = "TRefundWalletAddressHere1234567890"  # Replace with real address
REFUND_FEE_USD = 2  # $2

# ── Upload config ─────────────────────────────────────────────────────────
UPLOAD_FOLDER = os.path.join(os.path.dirname(__file__), "static", "uploads")
REFUND_UPLOAD_FOLDER = os.path.join(os.path.dirname(__file__), "static", "refund_uploads")
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}
MAX_UPLOAD_SIZE = 10 * 1024 * 1024  # 10 MB
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(REFUND_UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["REFUND_UPLOAD_FOLDER"] = REFUND_UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_SIZE

# ── DB helpers ────────────────────────────────────────────────────────────
def db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as c:
        c.executescript("""
            CREATE TABLE IF NOT EXISTS products (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                name        TEXT NOT NULL,
                price_cents INTEGER NOT NULL,
                description TEXT,
                badge       TEXT,
                icon        TEXT
            );
            CREATE TABLE IF NOT EXISTS orders (
                id                  INTEGER PRIMARY KEY AUTOINCREMENT,
                access_token        TEXT NOT NULL UNIQUE,
                email               TEXT NOT NULL,
                product_id          INTEGER NOT NULL,
                quantity            INTEGER NOT NULL DEFAULT 1,
                total_cents         INTEGER NOT NULL,
                receipt_filename    TEXT,
                status              TEXT NOT NULL DEFAULT 'pending',
                rejection_reason    TEXT,
                insurance_added     INTEGER DEFAULT 0,
                refund_status       TEXT DEFAULT 'none',
                created_at          TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS refund_requests (
                id                  INTEGER PRIMARY KEY AUTOINCREMENT,
                order_token         TEXT NOT NULL,
                email               TEXT NOT NULL,
                screenshot_filename TEXT NOT NULL,
                status              TEXT NOT NULL DEFAULT 'pending',
                created_at          TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(order_token) REFERENCES orders(access_token)
            );
        """)
        if c.execute("SELECT COUNT(*) FROM products").fetchone()[0] == 0:
            c.executemany(
                "INSERT INTO products(name,price_cents,description,badge,icon) VALUES(?,?,?,?,?)",
                [
                    ("$50 Steam Gift Card",   5000, "Digital code delivered instantly. Works worldwide.", "🔥 Best Seller", "steam"),
                    ("Amazon $25 Gift Card",  2500, "Redeem on Amazon.com – thousands of products.",      "⭐ Top Rated",   "amazon"),
                    ("Netflix 1 Month Premium",1500, "4K Ultra HD streaming on 4 screens.",                "🎬 Trending",    "netflix"),
                    ("PlayStation Store $20", 2000, "US region, works on PS4/PS5.",                        "🎮 Limited",     "playstation"),
                    ("Discord Nitro 3 Months",2400, "Full Nitro perks – animated avatars, boosts, and more.","💎 Value",      "discord"),
                    ("Apple Gift Card $15",   1500, "Use on App Store, iTunes, Apple Music.",              "🍎 Apple",       "apple"),
                ]
            )

# === FIX: Ensure tables exist on app startup (for gunicorn/render) ===
init_db()

# ── Utilities ─────────────────────────────────────────────────────────────
_CHARSET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

def gen_key():
    return "-".join("".join(secrets.choice(_CHARSET) for _ in range(4)) for _ in range(4))

def gen_access_token():
    return secrets.token_urlsafe(32)

def fmt(cents):
    return f"${cents/100:.2f}"

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

def get_cart():
    return session.get("cart", {})

def save_cart(c):
    session["cart"] = c
    session.modified = True

def cart_items():
    cart = get_cart()
    if not cart:
        return [], 0
    conn = db()
    rows, total = [], 0
    for pid, qty in cart.items():
        p = conn.execute("SELECT * FROM products WHERE id=?", (int(pid),)).fetchone()
        if p:
            sub = p["price_cents"] * qty
            rows.append({"p": p, "qty": qty, "sub": sub})
            total += sub
    conn.close()
    return rows, total

def cart_count():
    c = get_cart()
    return sum(c.values()) if c else 0

# ── CSRF protection ───────────────────────────────────────────────────────
def generate_csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(32)
    return session["_csrf_token"]

app.jinja_env.globals["csrf_token"] = generate_csrf_token

def csrf_protect(f):
    @wraps(f)
    def wrapped(*args, **kwargs):
        if request.method == "POST":
            session_token = session.get("_csrf_token")
            form_token    = request.form.get("_csrf_token", "")
            if not session_token or not hmac.compare_digest(session_token, form_token):
                abort(403)
        return f(*args, **kwargs)
    return wrapped

def _csrf():
    return f'<input type="hidden" name="_csrf_token" value="{generate_csrf_token()}">'

# ── Admin helpers ─────────────────────────────────────────────────────────
def admin_required(f):
    @wraps(f)
    def wrapped(*a, **kw):
        if not session.get("admin_ok"):
            return redirect(url_for("admin_login"))
        return f(*a, **kw)
    return wrapped

# ── Rate limiter ──────────────────────────────────────────────────────────
import time
_login_attempts: dict = {}
LOGIN_MAX  = 5
LOGIN_WIN  = 300

def _client_ip():
    return request.headers.get("X-Forwarded-For", request.remote_addr or "unknown").split(",")[0].strip()

def rate_limit_check(ip):
    now   = time.time()
    times = [t for t in _login_attempts.get(ip, []) if now - t < LOGIN_WIN]
    _login_attempts[ip] = times
    if len(times) >= LOGIN_MAX:
        return False
    times.append(now)
    _login_attempts[ip] = times
    return True

def rate_limit_reset(ip):
    _login_attempts.pop(ip, None)

# ── Flash helper ──────────────────────────────────────────────────────────
def flash(msg, cat="success"):
    msgs = session.get("_flash", [])
    msgs.append((cat, msg))
    session["_flash"] = msgs

# ── SVG Icons ─────────────────────────────────────────────────────────────
ICONS = {
    "shield": '<svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
    "zap":    '<svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>',
    "lock":   '<svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
    "copy":   '<svg xmlns="http://www.w3.org/2000/svg" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
    "key":    '<svg xmlns="http://www.w3.org/2000/svg" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>',
    "arrow":  '<svg xmlns="http://www.w3.org/2000/svg" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="19" y1="12" x2="5" y2="12"/><polyline points="12 19 5 12 12 5"/></svg>',
    "check":  '<svg xmlns="http://www.w3.org/2000/svg" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>',
    "upload": '<svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="16 16 12 12 8 16"/><line x1="12" y1="12" x2="12" y2="21"/><path d="M20.39 18.39A5 5 0 0 0 18 9h-1.26A8 8 0 1 0 3 16.3"/></svg>',
    "warn":   '<svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>',
    "trash":  '<svg xmlns="http://www.w3.org/2000/svg" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/></svg>',
    "eye":    '<svg xmlns="http://www.w3.org/2000/svg" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>',
    "x":      '<svg xmlns="http://www.w3.org/2000/svg" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>',
    "mail":   '<svg xmlns="http://www.w3.org/2000/svg" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/></svg>',
    "usdt":   '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 6v6m0 0v6m0-6h4m-4 0H8"/></svg>',
}

# ══════════════════════════════════════════════════════════════════════════
#  BASE HTML LAYOUT  — clean light theme
# ══════════════════════════════════════════════════════════════════════════
CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;500;600;700;800;900&family=Space+Mono:wght@400;700&display=swap');

:root {
  --void:    #ffffff;
  --ink:     #f8f9fc;
  --card:    #ffffff;
  --surface: #f1f3f7;
  --hover:   #e9ecef;
  --rim:     rgba(0,0,0,.08);
  --rim2:    rgba(0,0,0,.12);
  --cyan:    #2563eb;
  --cyan2:   #1d4ed8;
  --gold:    #f59e0b;
  --gold2:   #d97706;
  --violet:  #8b5cf6;
  --rose:    #ef4444;
  --amber:   #f97316;
  --emerald: #10b981;
  --t1:      #1f2937;
  --t2:      #4b5563;
  --t3:      #9ca3af;
  --r1: 8px; --r2: 14px; --r3: 22px;
  --display: 'Outfit', sans-serif;
  --mono:    'Space Mono', monospace;
}

*, *::before, *::after { box-sizing: border-box; }

body {
  margin: 0; padding: 0;
  background: var(--void);
  color: var(--t1);
  font-family: var(--display);
  font-size: .93rem;
  line-height: 1.65;
  min-height: 100vh;
  overflow-x: hidden;
}

/* ── NAVBAR ── */
.gk-nav {
  position: sticky; top: 0; z-index: 150;
  background: white;
  backdrop-filter: blur(24px) saturate(180%);
  border-bottom: 1px solid var(--rim);
}
.gk-nav .container {
  display: flex; align-items: center;
  justify-content: space-between;
  padding: .9rem 1.25rem;
}
.brand {
  font-family: var(--display); font-size: 1.4rem; font-weight: 900;
  color: var(--t1); text-decoration: none; letter-spacing: -.3px;
}
.brand em { font-style: normal; color: var(--cyan); }
.nav-links { display: flex; align-items: center; gap: .5rem; }
.nav-a {
  color: var(--t2); font-size: .84rem; font-weight: 500;
  text-decoration: none; padding: .35rem .75rem;
  border-radius: var(--r1); transition: color .18s, background .18s;
}
.nav-a:hover { color: var(--t1); background: var(--surface); }
.cart-btn {
  display: flex; align-items: center; gap: .45rem;
  background: var(--surface); border: 1px solid var(--rim2);
  color: var(--t1); text-decoration: none;
  padding: .38rem .9rem; border-radius: var(--r1);
  font-size: .84rem; font-weight: 600;
  transition: border-color .2s, background .2s;
}
.cart-btn:hover { border-color: var(--cyan); background: var(--hover); color: var(--t1); }
.cart-chip {
  background: var(--cyan); color: white;
  font-size: .62rem; font-weight: 900; border-radius: 50%;
  width: 17px; height: 17px;
  display: inline-flex; align-items: center; justify-content: center;
  transition: transform .2s;
}
.cart-chip.hidden { opacity: 0; transform: scale(0); }

/* ── FLASH ── */
.flash-stack { position: fixed; top: 72px; right: 1.25rem; z-index: 300; display: flex; flex-direction: column; gap: .5rem; }
.flash-msg {
  display: flex; align-items: center; gap: .65rem;
  background: var(--card); border: 1px solid var(--rim2);
  border-left: 3px solid var(--cyan); border-radius: var(--r1);
  padding: .75rem 1rem; font-size: .83rem;
  animation: slideIn .3s cubic-bezier(.34,1.56,.64,1);
  min-width: 260px; max-width: 380px;
}
.flash-error { border-left-color: var(--rose); }
.flash-icon {
  width: 20px; height: 20px; border-radius: 50%;
  font-size: .7rem; font-weight: 700; flex-shrink: 0;
  background: rgba(0,229,200,.1); color: var(--cyan);
  display: flex; align-items: center; justify-content: center;
}
.flash-error .flash-icon { background: rgba(244,63,94,.1); color: var(--rose); }
@keyframes slideIn { from { transform: translateX(20px); opacity: 0; } to { transform: none; opacity: 1; } }

/* ── LAYOUT ── */
.container { max-width: 1180px; margin: 0 auto; padding: 0 1.25rem; }
.section { padding: 3rem 0; position: relative; z-index: 1; }

/* ── EYEBROW ── */
.eyebrow {
  font-family: var(--mono); font-size: .65rem; font-weight: 700;
  color: var(--cyan); letter-spacing: 3px; text-transform: uppercase;
  display: flex; align-items: center; gap: .6rem; margin-bottom: .65rem;
}
.eyebrow::before, .eyebrow::after {
  content: ''; display: block; height: 1px; width: 20px;
  background: var(--cyan); opacity: .4;
}

/* ── PAGE TITLE ── */
.page-title {
  font-family: var(--display); font-size: clamp(2rem,4vw,3.4rem);
  font-weight: 900; line-height: 1.06; letter-spacing: -.6px; color: var(--t1);
}
.page-title span { color: var(--cyan); }

/* ── HERO ── */
.hero { padding: 2rem 0 2rem; position: relative; z-index: 1; }
.hero p { color: var(--t2); font-size: 1rem; max-width: 520px; margin: 1rem 0 2rem; line-height: 1.7; }
.hero-pills { display: flex; gap: .75rem; flex-wrap: wrap; }
.hero-pill {
  display: flex; align-items: center; gap: .4rem;
  background: var(--surface); border: 1px solid var(--rim);
  border-radius: 100px; padding: .3rem .9rem;
  font-size: .77rem; color: var(--t2); font-weight: 500;
}
.hero-pill svg { color: var(--cyan); }

/* ── PRODUCT GRID ── */
.products-grid {
  display: grid; grid-template-columns: repeat(auto-fill, minmax(300px,1fr));
  gap: 1.35rem; margin-top: 2.5rem;
}
.p-card {
  background: var(--card); border: 1px solid var(--rim);
  border-radius: var(--r3); padding: 1.85rem;
  display: flex; flex-direction: column;
  transition: transform .22s, border-color .22s, box-shadow .22s;
  position: relative; overflow: hidden;
}
.p-card::before {
  content: ''; position: absolute; top: 0; left: 0; right: 0; height: 1px;
  background: var(--card-line, linear-gradient(90deg, var(--cyan), var(--violet)));
  opacity: 0; transition: opacity .22s;
}
.p-card:hover {
  transform: translateY(-6px);
  border-color: rgba(37,99,235,.2);
  box-shadow: 0 20px 60px rgba(0,0,0,.1), 0 0 40px rgba(37,99,235,.07);
}
.p-card:hover::before { opacity: 1; }
.p-card-discord { --card-line: linear-gradient(90deg,#5865f2,#a78bfa); }
.p-card-steam   { --card-line: linear-gradient(90deg, var(--cyan), var(--emerald)); }
.p-card-minecraft { --card-line: linear-gradient(90deg, var(--emerald), var(--amber)); }

.p-icon {
  width: 54px; height: 54px; border-radius: var(--r2); font-size: 1.6rem;
  display: flex; align-items: center; justify-content: center;
  background: var(--p-icon-bg, rgba(0,229,200,.08));
  border: 1px solid var(--p-icon-rim, rgba(0,229,200,.15));
  margin-bottom: 1.25rem; flex-shrink: 0;
}
.p-card-discord  .p-icon { --p-icon-bg:rgba(88,101,242,.1); --p-icon-rim:rgba(88,101,242,.2); }
.p-card-minecraft .p-icon { --p-icon-bg:rgba(16,185,129,.08); --p-icon-rim:rgba(16,185,129,.18); }

.p-badge {
  position: absolute; top: 1.2rem; right: 1.2rem;
  font-family: var(--mono); font-size: .6rem; font-weight: 700;
  letter-spacing: .5px; text-transform: uppercase;
  padding: .18rem .55rem; border-radius: 3px;
}
.p-badge-discord  { background:rgba(88,101,242,.14);color:#a5b4fc;border:1px solid rgba(88,101,242,.28); }
.p-badge-steam    { background:rgba(0,229,200,.1);color:var(--cyan);border:1px solid rgba(0,229,200,.22); }
.p-badge-minecraft{ background:rgba(16,185,129,.1);color:var(--emerald);border:1px solid rgba(16,185,129,.22); }

.p-name  { font-family:var(--display);font-size:1.25rem;font-weight:800;color:var(--t1);margin-bottom:.4rem; }
.p-desc  { font-size:.82rem;color:var(--t2);line-height:1.6;flex:1;margin-bottom:1.4rem; }
.p-footer{ display:flex;align-items:center;justify-content:space-between;gap:.75rem; }
.p-price { font-family:var(--display);font-size:1.75rem;font-weight:900;color:var(--t1); }
.p-price small { font-size:.68rem;font-weight:400;color:var(--t3);margin-left:.25rem; }

/* Trust bar */
.trust-bar {
  display:flex;align-items:center;flex-wrap:wrap;gap:1.25rem;
  background:var(--card);border:1px solid var(--rim);
  border-radius:var(--r2);padding:1.1rem 1.5rem;margin-top:2.5rem;
}
.trust-item { display:flex;align-items:center;gap:.45rem;font-size:.78rem;color:var(--t2); }
.trust-item svg { color:var(--cyan); }

/* ── BUTTONS ── */
.btn-cyan {
  display:inline-flex;align-items:center;gap:.4rem;
  background: linear-gradient(135deg, var(--cyan), #1d4ed8);
  color:white;font-family:var(--display);font-weight:700;
  font-size:.9rem;letter-spacing:.2px;border:none;
  border-radius:var(--r1);padding:.6rem 1.35rem;
  cursor:pointer;text-decoration:none;
  transition:filter .18s,transform .15s;
}
.btn-cyan:hover { filter:brightness(1.1);transform:translateY(-1px);color:white; }

.btn-gold {
  display:inline-flex;align-items:center;gap:.4rem;
  background: linear-gradient(135deg, var(--gold), var(--gold2));
  color:white;font-family:var(--display);font-weight:700;
  font-size:.9rem;border:none;border-radius:var(--r1);padding:.6rem 1.35rem;
  cursor:pointer;text-decoration:none;transition:filter .18s,transform .15s;
}
.btn-gold:hover { filter:brightness(1.1);transform:translateY(-1px);color:white; }

.btn-outline {
  display:inline-flex;align-items:center;gap:.4rem;
  background:transparent;color:var(--t1);font-family:var(--display);
  font-weight:600;font-size:.88rem;border:1px solid var(--rim2);
  border-radius:var(--r1);padding:.52rem 1.1rem;
  cursor:pointer;text-decoration:none;
  transition:border-color .2s,background .2s,color .2s;
}
.btn-outline:hover { border-color:var(--cyan);background:rgba(37,99,235,.05);color:var(--cyan); }

.btn-green {
  display:inline-flex;align-items:center;gap:.35rem;
  background:rgba(16,185,129,.12);color:var(--emerald);
  border:1px solid rgba(16,185,129,.25);border-radius:var(--r1);
  padding:.4rem .85rem;font-size:.8rem;font-weight:700;
  cursor:pointer;text-decoration:none;transition:background .18s;
}
.btn-green:hover { background:rgba(16,185,129,.22); }

.btn-red {
  display:inline-flex;align-items:center;gap:.35rem;
  background:rgba(244,63,94,.1);color:var(--rose);
  border:1px solid rgba(244,63,94,.22);border-radius:var(--r1);
  padding:.4rem .85rem;font-size:.8rem;font-weight:700;
  cursor:pointer;text-decoration:none;transition:background .18s;
}
.btn-red:hover { background:rgba(244,63,94,.2); }

.w-full { width:100%;justify-content:center; }

/* ── CART ── */
.cart-layout { display:grid;grid-template-columns:1fr 340px;gap:1.5rem;margin-top:2rem; }
@media(max-width:768px) { .cart-layout { grid-template-columns:1fr; } }
.cart-item {
  display:flex;align-items:center;gap:1.1rem;
  background:var(--card);border:1px solid var(--rim);
  border-radius:var(--r2);padding:1.1rem 1.35rem;
  margin-bottom:.7rem;transition:border-color .18s;
}
.cart-item:hover { border-color:var(--rim2); }
.c-icon { width:46px;height:46px;background:var(--surface);border-radius:var(--r1);display:flex;align-items:center;justify-content:center;font-size:1.5rem;flex-shrink:0; }
.c-info { flex:1; }
.c-name { font-family:var(--display);font-weight:700;font-size:1rem;margin-bottom:.1rem; }
.c-unit { font-size:.74rem;color:var(--t3); }
.c-price{ font-family:var(--mono);font-weight:700;font-size:.93rem;color:var(--t1);min-width:65px;text-align:right; }
.qty-field {
  background:var(--surface);border:1px solid var(--rim2);
  border-radius:var(--r1);color:var(--t1);text-align:center;
  width:54px;padding:.28rem .4rem;font-size:.84rem;
  font-family:var(--mono);outline:none;transition:border-color .18s;
}
.qty-field:focus { border-color:var(--cyan); }

/* ── SUMMARY / REVIEW BOX ── */
.summary-box {
  background:var(--card);border:1px solid var(--rim);
  border-radius:var(--r2);padding:1.4rem;position:sticky;top:76px;
}
.summary-box h3, .review-box h3 {
  font-family:var(--display);font-size:1rem;font-weight:700;
  border-bottom:1px solid var(--rim);padding-bottom:.75rem;margin-bottom:1rem;
}
.s-row { display:flex;justify-content:space-between;font-size:.84rem;color:var(--t2);margin-bottom:.5rem; }
.s-row.total {
  font-family:var(--display);font-size:1.15rem;font-weight:800;color:var(--t1);
  border-top:1px solid var(--rim);padding-top:.75rem;margin-top:.25rem;margin-bottom:1.1rem;
}
.s-row.total span:last-child { color:var(--cyan); }

/* ── EMPTY STATE ── */
.empty-state { text-align:center;padding:4.5rem 0; }
.empty-icon { font-size:3rem;color:var(--t3);display:block;margin-bottom:1rem; }
.empty-state h2 { font-family:var(--display);font-size:1.4rem;color:var(--t2);margin-bottom:.4rem; }
.empty-state p  { color:var(--t3);font-size:.85rem;margin-bottom:1.5rem; }

/* ── FORMS ── */
.form-card {
  background:var(--card);border:1px solid var(--rim);
  border-radius:var(--r3);padding:2rem;
}
.form-card h2 {
  font-family:var(--display);font-size:1.3rem;font-weight:700;
  border-bottom:1px solid var(--rim);padding-bottom:1rem;margin-bottom:1.5rem;
}
.f-group { margin-bottom:1.25rem; }
.f-label {
  display:block;font-size:.71rem;font-weight:700;
  text-transform:uppercase;letter-spacing:.5px;color:var(--t3);margin-bottom:.38rem;
}
.f-input {
  width:100%;background:var(--surface);border:1px solid var(--rim2);
  border-radius:var(--r1);color:var(--t1);padding:.65rem 1rem;
  font-family:var(--display);font-size:.88rem;outline:none;
  transition:border-color .18s, box-shadow .18s;
}
.f-input:focus { border-color:var(--cyan);box-shadow:0 0 0 3px rgba(37,99,235,.1); }
.f-input::placeholder { color:var(--t3); }
.f-hint { font-size:.72rem;color:var(--t3);margin-top:.3rem; }

/* ── CRYPTO PAYMENT BOX ── */
.crypto-box {
  background: linear-gradient(135deg, rgba(37,99,235,.05), rgba(37,99,235,.02));
  border: 1px solid rgba(37,99,235,.2);
  border-radius: var(--r3); padding: 2rem; margin-bottom: 1.5rem;
}
.crypto-header {
  display:flex;align-items:center;gap:1rem;margin-bottom:1.5rem;
}
.usdt-badge {
  display:flex;align-items:center;gap:.5rem;
  background:rgba(37,99,235,.1);border:1px solid rgba(37,99,235,.25);
  border-radius:100px;padding:.4rem 1rem;
  font-family:var(--mono);font-size:.78rem;font-weight:700;color:var(--cyan);
}
.network-badge {
  background:rgba(245,158,11,.08);border:1px solid rgba(245,158,11,.2);
  border-radius:100px;padding:.4rem .9rem;
  font-family:var(--mono);font-size:.75rem;font-weight:700;color:var(--gold);
}
.address-block {
  background:var(--surface);border:1px solid rgba(37,99,235,.2);
  border-radius:var(--r2);padding:1.1rem 1.25rem;margin-bottom:1rem;
  font-family:var(--mono);font-size:.88rem;color:var(--cyan);
  word-break:break-all;letter-spacing:.5px;position:relative;
  box-shadow:inset 0 0 40px rgba(37,99,235,.03), 0 0 20px rgba(37,99,235,.06);
}
.address-label {
  font-family:var(--mono);font-size:.6rem;font-weight:700;
  letter-spacing:2px;text-transform:uppercase;color:var(--t3);margin-bottom:.5rem;
}

/* ⚠ TRC20 WARNING — RED ALERT */
.trc20-warning {
  background: linear-gradient(135deg, rgba(244,63,94,.12), rgba(244,63,94,.06));
  border: 2px solid rgba(244,63,94,.4);
  border-radius: var(--r2); padding: 1rem 1.25rem;
  display: flex; align-items: flex-start; gap: .75rem;
  margin: 1rem 0;
}
.trc20-warning-icon {
  width: 36px; height: 36px; border-radius: 50%; flex-shrink: 0;
  background: rgba(244,63,94,.15); display:flex;align-items:center;justify-content:center;
  font-size: 1.1rem;
}
.trc20-warning-text strong {
  display:block;font-family:var(--display);font-size:1rem;font-weight:800;
  color:var(--rose);margin-bottom:.25rem;letter-spacing:-.2px;
}
.trc20-warning-text span { font-size:.83rem;color:#fda4b0;line-height:1.6; }

/* Upload zone */
.upload-zone {
  background:var(--surface);border:2px dashed var(--rim2);
  border-radius:var(--r2);padding:2rem;text-align:center;
  cursor:pointer;transition:border-color .2s,background .2s;
  position:relative;
}
.upload-zone:hover, .upload-zone.dragover {
  border-color:var(--cyan);background:rgba(37,99,235,.04);
}
.upload-zone input[type="file"] {
  position:absolute;inset:0;opacity:0;cursor:pointer;width:100%;height:100%;
}
.upload-icon { font-size:2rem;margin-bottom:.5rem; }
.upload-zone p { font-size:.83rem;color:var(--t2);margin:.4rem 0 0; }
.upload-zone span { font-size:.72rem;color:var(--t3); }
.upload-preview { margin-top:.75rem;display:none; }
.upload-preview img { max-width:100%;border-radius:var(--r1);border:1px solid var(--rim2); }

/* ── ORDER / KEY BOX ── */
.success-banner {
  background:linear-gradient(135deg,rgba(16,185,129,.1),rgba(16,185,129,.03));
  border:1px solid rgba(16,185,129,.25);border-radius:var(--r3);
  padding:1.4rem 1.75rem;display:flex;align-items:center;gap:1.1rem;margin-bottom:1.75rem;
}
.success-circle {
  width:52px;height:52px;border-radius:50%;flex-shrink:0;
  background:rgba(16,185,129,.12);display:flex;align-items:center;justify-content:center;font-size:1.3rem;
}
.pending-banner {
  background:linear-gradient(135deg,rgba(251,146,60,.1),rgba(251,146,60,.03));
  border:1px solid rgba(251,146,60,.25);border-radius:var(--r3);
  padding:1.4rem 1.75rem;display:flex;align-items:center;gap:1.1rem;margin-bottom:1.75rem;
}
.pending-circle {
  width:52px;height:52px;border-radius:50%;flex-shrink:0;
  background:rgba(251,146,60,.12);display:flex;align-items:center;justify-content:center;font-size:1.3rem;
}
.key-box { background:var(--card);border:1px solid var(--rim);border-radius:var(--r3);padding:1.6rem 1.75rem;margin-bottom:1.25rem; }
.key-label { font-family:var(--mono);font-size:.64rem;color:var(--t3);letter-spacing:2px;text-transform:uppercase;display:flex;align-items:center;gap:.5rem;margin-bottom:.8rem; }
.key-display {
  background:var(--surface);border:1px solid rgba(37,99,235,.25);
  border-radius:var(--r2);padding:1.25rem 1.3rem;
  font-family:var(--mono);font-size:1.5rem;font-weight:700;letter-spacing:4px;
  color:var(--cyan);text-align:center;position:relative;overflow:hidden;
  box-shadow:inset 0 0 40px rgba(37,99,235,.03), 0 0 30px rgba(37,99,235,.08);
}
@keyframes scan { 0%{top:0;opacity:.5} 60%{opacity:.5} 100%{top:100%;opacity:0} }
.key-scan { position:absolute;left:0;right:0;height:1.5px;background:linear-gradient(90deg,transparent,var(--cyan),transparent);animation:scan 3s ease-in-out infinite;pointer-events:none; }
.copy-btn {
  display:flex;align-items:center;justify-content:center;gap:.45rem;width:100%;margin-top:.65rem;
  background:rgba(37,99,235,.06);border:1px solid rgba(37,99,235,.18);color:var(--cyan);
  border-radius:var(--r1);padding:.5rem;font-size:.8rem;font-family:var(--display);
  font-weight:600;cursor:pointer;transition:background .18s;
}
.copy-btn:hover { background:rgba(37,99,235,.13); }
.warn-note {
  background:rgba(251,146,60,.06);border:1px solid rgba(251,146,60,.2);
  border-radius:var(--r1);padding:.7rem .9rem;font-size:.78rem;color:var(--amber);
  display:flex;align-items:flex-start;gap:.55rem;margin-top:.7rem;
}
.warn-note svg { flex-shrink:0;margin-top:2px; }

/* ── DETAIL CARD ── */
.detail-card { background:var(--card);border:1px solid var(--rim);border-radius:var(--r3);padding:1.4rem 1.75rem; }
.detail-card h3 {
  font-family:var(--mono);font-size:.65rem;color:var(--t3);
  letter-spacing:1.5px;text-transform:uppercase;
  border-bottom:1px solid var(--rim);padding-bottom:.65rem;margin-bottom:.9rem;
}
.d-row { display:flex;justify-content:space-between;align-items:center;padding:.45rem 0;border-bottom:1px solid var(--rim);font-size:.84rem; }
.d-row:last-child { border-bottom:none; }
.d-label { color:var(--t2); }
.d-val   { color:var(--t1);font-weight:500; }
.mono-val { font-family:var(--mono);font-size:.78rem;color:var(--cyan); }
.status-ok   { font-family:var(--mono);font-size:.65rem;font-weight:700;letter-spacing:.5px;text-transform:uppercase;padding:.18rem .55rem;border-radius:3px;background:rgba(16,185,129,.1);color:var(--emerald);border:1px solid rgba(16,185,129,.22); }
.status-pend { font-family:var(--mono);font-size:.65rem;font-weight:700;letter-spacing:.5px;text-transform:uppercase;padding:.18rem .55rem;border-radius:3px;background:rgba(251,146,60,.1);color:var(--amber);border:1px solid rgba(251,146,60,.22); }
.status-rej  { font-family:var(--mono);font-size:.65rem;font-weight:700;letter-spacing:.5px;text-transform:uppercase;padding:.18rem .55rem;border-radius:3px;background:rgba(244,63,94,.1);color:var(--rose);border:1px solid rgba(244,63,94,.22); }

/* ── REVIEW BOX ── */
.review-box { background:var(--card);border:1px solid var(--rim);border-radius:var(--r2);padding:1.4rem;position:sticky;top:76px; }
.r-row { display:flex;justify-content:space-between;align-items:flex-start;padding:.55rem 0;border-bottom:1px solid var(--rim);font-size:.84rem; }
.r-row:last-of-type { border-bottom:none; }
.r-name { color:var(--t1);font-weight:500; }
.r-qty  { font-size:.73rem;color:var(--t3); }
.r-price{ font-family:var(--mono);font-size:.83rem;color:var(--t1); }
.r-total{ display:flex;justify-content:space-between;font-family:var(--display);font-size:1.1rem;font-weight:800;border-top:1px solid var(--rim);padding-top:.9rem;margin-top:.5rem; }
.r-total span:last-child { color:var(--cyan); }

/* ── CHECKOUT LAYOUT ── */
.checkout-layout { display:grid;grid-template-columns:1fr 340px;gap:1.5rem;margin-top:2rem; }
@media(max-width:768px) { .checkout-layout { grid-template-columns:1fr; } }

/* ── BREADCRUMB ── */
.breadcrumb-gk { display:flex;align-items:center;gap:.45rem;font-size:.76rem;color:var(--t3);margin-bottom:.5rem;flex-wrap:wrap; }
.breadcrumb-gk a { color:var(--t3);text-decoration:none;transition:color .15s; }
.breadcrumb-gk a:hover { color:var(--cyan); }
.breadcrumb-gk .sep { opacity:.5;font-size:.64rem; }

/* ── ERROR PAGE ── */
.error-page { text-align:center;padding:5rem 0; }
.error-code { font-family:var(--mono);font-size:5.5rem;font-weight:700;color:var(--t3);line-height:1;margin-bottom:.75rem; }
.error-page h2 { font-family:var(--display);font-size:1.4rem;color:var(--t2);margin-bottom:.5rem; }
.error-page p  { color:var(--t3);font-size:.88rem;margin-bottom:2rem; }

/* ── FOOTER ── */
.gk-footer {
  border-top:1px solid var(--rim);padding:1.25rem 0;
  text-align:center;font-size:.75rem;color:var(--t3);position:relative;z-index:1;
}

/* ── SCROLLBAR ── */
::-webkit-scrollbar { width:5px; }
::-webkit-scrollbar-track { background:var(--void); }
::-webkit-scrollbar-thumb { background:rgba(0,0,0,.15);border-radius:3px; }
</style>
"""

def html(body, title="GameKeyShop", extra_js=""):
    cc = cart_count()
    csrf_field = _csrf()
    chip = (
        f'<span class="cart-chip" id="cartBadge">{cc}</span>'
        if cc else
        '<span class="cart-chip hidden" id="cartBadge">0</span>'
    )
    flash_html = ""
    msgs = session.pop("_flash", [])
    if msgs:
        flash_html = '<div class="flash-stack" id="flashStack">'
        for cat, msg in msgs:
            icon = "✓" if cat == "success" else "!"
            flash_html += f'<div class="flash-msg flash-{cat}"><span class="flash-icon">{icon}</span>{msg}</div>'
        flash_html += "</div>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} — GameKeyShop</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;500;600;700;800;900&family=Space+Mono:wght@400;700&display=swap" rel="stylesheet">
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
{CSS}
</head>
<body>
<nav class="gk-nav">
  <div class="container">
    <a class="brand" href="/">Game<em>Key</em>Shop</a>
    <div class="nav-links">
      <a class="nav-a" href="/">Store</a>
      <a class="cart-btn" href="/cart">
        <svg xmlns="http://www.w3.org/2000/svg" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M6 2L3 6v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V6l-3-4z"/><line x1="3" y1="6" x2="21" y2="6"/><path d="M16 10a4 4 0 0 1-8 0"/></svg>
        Cart {chip}
      </a>
    </div>
  </div>
</nav>
{flash_html}
<main>
  <div class="container">
    {body}
  </div>
</main>
<footer class="gk-footer">
  <div class="container">
    © 2025 GameKeyShop &nbsp;·&nbsp; Instant Digital Delivery &nbsp;·&nbsp; 24/7 Support
  </div>
</footer>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>
<script>
  setTimeout(()=>{{
    const s=document.getElementById('flashStack');
    if(s){{s.style.transition='opacity .4s';s.style.opacity='0';setTimeout(()=>s.remove(),420);}}
  }},3800);
</script>
{extra_js}
</body>
</html>"""

# ══════════════════════════════════════════════════════════════════════════
#  ROUTE: HOME / STORE
# ══════════════════════════════════════════════════════════════════════════
@app.get("/")
def index():
    conn     = db()
    products = conn.execute("SELECT * FROM products").fetchall()
    conn.close()

    icon_map = {"discord": "🎮", "steam": "🎯", "minecraft": "⛏️", "amazon": "📦", "netflix": "🎬", "playstation": "🎮", "apple": "🍎"}
    badge_cls = {"discord": "p-badge-discord", "steam": "p-badge-steam", "minecraft": "p-badge-minecraft",
                 "amazon": "p-badge-steam", "netflix": "p-badge-discord", "playstation": "p-badge-minecraft",
                 "apple": "p-badge-discord"}

    cards = ""
    for p in products:
        cards += f"""
        <div class="p-card p-card-{p['icon']}">
          <span class="p-badge {badge_cls.get(p['icon'], 'p-badge-steam')}">{p['badge']}</span>
          <div class="p-icon">{icon_map.get(p['icon'], '🎁')}</div>
          <div class="p-name">{p['name']}</div>
          <div class="p-desc">{p['description']}</div>
          <div class="p-footer">
            <div class="p-price">{fmt(p['price_cents'])}<small>USDT</small></div>
            <form method="POST" action="/cart/add/{p['id']}" style="margin:0">
              {_csrf()}
              <button type="submit" class="btn-cyan">
                {ICONS['zap']} Add to Cart
              </button>
            </form>
          </div>
        </div>"""

    hero = """
    <div style="background: linear-gradient(135deg, #e0f2fe 0%, #ffffff 100%); border-radius: 24px; padding: 2rem; margin-bottom: 2rem;">
      <h1 class="page-title" style="font-size: 2.5rem;">Gift Cards & Game Keys<br><span style="color: #2563eb;">Instant Delivery</span></h1>
      <p class="lead" style="color: #4b5563;">Get your digital codes in minutes – 100% safe, trusted by 10,000+ customers.</p>
      <div class="hero-pills" style="margin-top: 1rem;">
        <div class="hero-pill">✅ 30-Day Money Back</div>
        <div class="hero-pill">⚡ Instant Email Delivery</div>
        <div class="hero-pill">🔒 SSL Secure Checkout</div>
      </div>
    </div>
    <div class="eyebrow"><span></span>🔥 Hot Deals<span></span></div>
    <h2 class="page-title" style="font-size: 1.75rem;">Trending Now</h2>
    """

    trust = f"""
    <div style="display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 1rem; background: white; border: 1px solid #e5e7eb; border-radius: 20px; padding: 1.2rem 1.5rem; margin: 2rem 0;">
      <div class="trust-item">✓ 100% Authentic Codes</div>
      <div class="trust-item">⚡ Delivery in 5–15 Minutes</div>
      <div class="trust-item">🔒 256‑bit SSL Secure</div>
      <div class="trust-item">💳 Crypto & Card Payments</div>
      <div class="trust-item">📞 24/7 Live Chat</div>
    </div>"""

    reviews = """
    <div style="margin: 3rem 0; background: #f1f5f9; border-radius: 24px; padding: 2rem;">
      <h3 style="font-size: 1.5rem; font-weight: 700; text-align: center; margin-bottom: 1.5rem;">What Our Customers Say</h3>
      <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(280px,1fr)); gap: 1.5rem;">
        <div style="background: white; border-radius: 16px; padding: 1.2rem; box-shadow: 0 4px 12px rgba(0,0,0,0.05);">
          <div style="color: #f59e0b;">★★★★★</div>
          <p style="margin: 0.5rem 0;">"Bought a $50 Steam card – received the code in under 2 minutes. Will buy again!"</p>
          <div style="font-weight: 600;">— Michael R.</div>
        </div>
        <div style="background: white; border-radius: 16px; padding: 1.2rem; box-shadow: 0 4px 12px rgba(0,0,0,0.05);">
          <div style="color: #f59e0b;">★★★★★</div>
          <p style="margin: 0.5rem 0;">"Netflix code worked perfectly. Saved me $5 compared to other sites."</p>
          <div style="font-weight: 600;">— Jessica L.</div>
        </div>
        <div style="background: white; border-radius: 16px; padding: 1.2rem; box-shadow: 0 4px 12px rgba(0,0,0,0.05);">
          <div style="color: #f59e0b;">★★★★★</div>
          <p style="margin: 0.5rem 0;">"Super fast support. I had an issue with my code and they replaced it instantly."</p>
          <div style="font-weight: 600;">— David K.</div>
        </div>
      </div>
    </div>"""

    urgency = """
    <div style="background: #fee2e2; border-left: 4px solid #ef4444; border-radius: 12px; padding: 0.75rem 1rem; margin-bottom: 1.5rem;">
      ⏳ <strong>Limited stock!</strong> Only 27 left at this price. Don't miss out.
    </div>"""

    body = urgency + hero + f'<div class="products-grid">{cards}</div>' + trust + reviews

    return html(body, "Store")

# ══════════════════════════════════════════════════════════════════════════
#  CART ROUTES (unchanged)
# ══════════════════════════════════════════════════════════════════════════
@app.post("/cart/add/<int:pid>")
@csrf_protect
def cart_add(pid):
    c = get_cart()
    c[str(pid)] = c.get(str(pid), 0) + 1
    save_cart(c)
    flash("Item added to cart!", "success")
    return redirect("/")

@app.post("/cart/update")
@csrf_protect
def cart_update():
    c   = get_cart()
    pid = request.form.get("product_id")
    qty = int(request.form.get("qty", 1))
    if qty <= 0:
        c.pop(pid, None)
    else:
        c[str(pid)] = qty
    save_cart(c)
    return redirect("/cart")

@app.get("/cart/remove/<pid>")
def cart_remove(pid):
    c = get_cart()
    c.pop(str(pid), None)
    save_cart(c)
    return redirect("/cart")

@app.get("/cart")
def cart_view():
    items, total = cart_items()
    icon_map = {"discord": "🎮", "steam": "🎯", "minecraft": "⛏️", "amazon": "📦", "netflix": "🎬", "playstation": "🎮", "apple": "🍎"}

    if not items:
        body = f"""
        <div class="empty-state">
          <span class="empty-icon">🛒</span>
          <h2>Your cart is empty</h2>
          <p>Browse our store and add something awesome.</p>
          <a href="/" class="btn-cyan">{ICONS['zap']} Browse Products</a>
        </div>"""
        return html(body, "Cart")

    rows = ""
    for it in items:
        rows += f"""
        <div class="cart-item">
          <div class="c-icon">{icon_map.get(it['p']['icon'], '🎁')}</div>
          <div class="c-info">
            <div class="c-name">{it['p']['name']}</div>
            <div class="c-unit">{fmt(it['p']['price_cents'])} USDT / unit</div>
          </div>
          <form method="POST" action="/cart/update">
            {_csrf()}
            <input type="hidden" name="product_id" value="{it['p']['id']}">
            <input type="number" name="qty" value="{it['qty']}" min="1" max="10" class="qty-field" onchange="this.form.submit()">
          </form>
          <div class="c-price">{fmt(it['sub'])}</div>
          <a href="/cart/remove/{it['p']['id']}" class="btn-red" style="padding:.3rem .7rem">{ICONS['trash']}</a>
        </div>"""

    summary_rows = "".join(
        f'<div class="s-row"><span>{it["p"]["name"]} × {it["qty"]}</span><span>{fmt(it["sub"])}</span></div>'
        for it in items
    )

    body = f"""
    <div style="margin-bottom:2rem;padding-top:2rem">
      <div class="eyebrow"><span></span>Your Cart<span></span></div>
      <h1 class="page-title" style="font-size:2.1rem">
        Shopping Cart
        <span style="font-size:1rem;color:var(--t3)">({len(items)} item{'s' if len(items)!=1 else ''})</span>
      </h1>
    </div>
    <div class="cart-layout">
      <div>{rows}</div>
      <div class="summary-box">
        <h3>Order Summary</h3>
        {summary_rows}
        <div class="s-row total"><span>Total</span><span>{fmt(total)} USDT</span></div>
        <a href="/checkout" class="btn-cyan w-full">{ICONS['lock']} Secure Checkout</a>
        <a href="/" class="btn-outline w-full" style="margin-top:.6rem">{ICONS['arrow']} Keep Shopping</a>
        <p style="text-align:center;font-size:.71rem;color:var(--t3);margin-top:.9rem">
          {ICONS['usdt']} Pay via USDT TRC20
        </p>
      </div>
    </div>"""

    return html(body, "Cart")

# ══════════════════════════════════════════════════════════════════════════
#  ROUTE: CHECKOUT (contact details + insurance checkbox) — unchanged
# ══════════════════════════════════════════════════════════════════════════
@app.route("/checkout", methods=["GET", "POST"])
@csrf_protect
def checkout():
    items, total = cart_items()
    if not items:
        return redirect("/cart")

    icon_map = {"discord": "🎮", "steam": "🎯", "minecraft": "⛏️", "amazon": "📦", "netflix": "🎬", "playstation": "🎮", "apple": "🍎"}

    if request.method == "POST":
        email = request.form.get("email", "").strip()
        name  = request.form.get("name",  "").strip()
        insurance = request.form.get("insurance", "off") == "on"   # pre-checked will send "on"
        if not email or not name:
            flash("Please fill in all fields.", "error")
            return redirect("/checkout")
        session["co_email"] = email
        session["co_name"]  = name
        session["co_insurance"] = insurance
        return redirect("/payment")

    # GET — show checkout form with pre-checked insurance
    review_rows = "".join(f"""
    <div class="r-row">
      <div>
        <div class="r-name">{icon_map.get(it['p']['icon'], '🎁')} {it['p']['name']}</div>
        <div class="r-qty">Qty: {it['qty']}</div>
      </div>
      <div class="r-price">{fmt(it['sub'])}</div>
    </div>""" for it in items)

    # Add insurance row in review (pre-checked)
    insurance_row = f"""
    <div class="r-row">
      <div>
        <div class="r-name">🛡️ Delivery Guarantee</div>
        <div class="r-qty">Refund protection</div>
      </div>
      <div class="r-price">{fmt(500)}</div>
    </div>"""
    total_with_insurance = total + 500

    body = f"""
    <div style="padding-top:2rem">
      <div class="breadcrumb-gk">
        <a href="/">Store</a><span class="sep">›</span>
        <a href="/cart">Cart</a><span class="sep">›</span>
        <span style="color:var(--t1)">Contact</span>
      </div>
      <div style="margin-bottom:2rem">
        <div class="eyebrow"><span></span>Step 1 of 2<span></span></div>
        <h1 class="page-title" style="font-size:2.1rem">{ICONS['mail']} Contact Details</h1>
      </div>
    </div>
    <div class="checkout-layout">
      <div class="form-card">
        <h2>Your Information</h2>
        <form method="POST" action="/checkout">
          {_csrf()}
          <div class="f-group">
            <label class="f-label" for="name">Full Name</label>
            <input class="f-input" type="text" id="name" name="name" placeholder="John Doe" required autocomplete="name">
          </div>
          <div class="f-group">
            <label class="f-label" for="email">Email Address</label>
            <input class="f-input" type="email" id="email" name="email" placeholder="you@example.com" required autocomplete="email">
            <div class="f-hint">Your game key will be accessible from your order page.</div>
          </div>
          <div class="f-group" style="display:flex; align-items:center; gap:0.6rem; margin:1rem 0;">
            <input type="checkbox" id="insurance" name="insurance" checked style="width:18px; height:18px;">
            <label for="insurance" style="color:var(--t1); font-weight:500;">Add Delivery Guarantee – $5 (full refund if key fails)</label>
          </div>
          <button type="submit" class="btn-cyan w-full" style="font-size:1rem;padding:.75rem">
            {ICONS['arrow']} Continue to Payment — {fmt(total_with_insurance)} USDT
          </button>
        </form>
      </div>
      <div class="review-box">
        <h3>Order Review</h3>
        {review_rows}
        {insurance_row}
        <div class="r-total"><span>Total</span><span>{fmt(total_with_insurance)} USDT</span></div>
        <p style="font-size:.72rem;color:var(--t3);text-align:center;margin-top:.9rem">
          All sales final. Keys delivered instantly after confirmation.
        </p>
      </div>
    </div>"""

    return html(body, "Checkout")

# ══════════════════════════════════════════════════════════════════════════
#  ROUTE: PAYMENT (crypto instructions + receipt upload) — unchanged
# ══════════════════════════════════════════════════════════════════════════
@app.route("/payment", methods=["GET", "POST"])
@csrf_protect
def payment():
    items, total = cart_items()
    if not items:
        return redirect("/cart")

    email = session.get("co_email", "")
    name  = session.get("co_name",  "")
    insurance = session.get("co_insurance", False)
    if not email or not name:
        return redirect("/checkout")

    # Add insurance to total if selected
    if insurance:
        total += 500

    if request.method == "POST":
        # Validate file
        f = request.files.get("receipt")
        if not f or f.filename == "":
            flash("Please upload your payment screenshot.", "error")
            return redirect("/payment")
        if not allowed_file(f.filename):
            flash("Only PNG/JPG/WEBP images are accepted.", "error")
            return redirect("/payment")

        fname = secrets.token_hex(16) + "." + secure_filename(f.filename).rsplit(".", 1)[-1].lower()
        f.save(os.path.join(UPLOAD_FOLDER, fname))

        conn        = db()
        first_token = None
        for it in items:
            token = gen_access_token()
            conn.execute(
                """INSERT INTO orders
                   (access_token, email, product_id, quantity, total_cents, receipt_filename, status, insurance_added)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (token, email, it["p"]["id"], it["qty"], it["sub"], fname, "pending", 1 if insurance else 0)
            )
            if first_token is None:
                first_token = token
        conn.commit()
        conn.close()

        session.pop("cart",     None)
        session.pop("co_email", None)
        session.pop("co_name",  None)
        session.pop("co_insurance", None)

        flash("Order submitted! We'll review your payment shortly.", "success")
        return redirect(f"/order/{first_token}")

    # GET — show payment instructions
    total_usdt = fmt(total)
    addr_js    = json.dumps(CRYPTO_ADDRESS)

    body = f"""
    <div style="padding-top:2rem">
      <div class="breadcrumb-gk">
        <a href="/">Store</a><span class="sep">›</span>
        <a href="/cart">Cart</a><span class="sep">›</span>
        <a href="/checkout">Contact</a><span class="sep">›</span>
        <span style="color:var(--t1)">Payment</span>
      </div>
      <div style="margin-bottom:2rem">
        <div class="eyebrow"><span></span>Step 2 of 2<span></span></div>
        <h1 class="page-title" style="font-size:2.1rem">{ICONS['usdt']} Send Payment</h1>
      </div>
    </div>
    <div class="checkout-layout">
      <div>
        <!-- CRYPTO BOX -->
        <div class="crypto-box">
          <div class="crypto-header">
            <div class="usdt-badge">{ICONS['usdt']} USDT</div>
            <div class="network-badge">⚡ TRC20</div>
            <div style="margin-left:auto;font-family:var(--mono);font-size:1.1rem;font-weight:700;color:var(--cyan)">{total_usdt}</div>
          </div>

          <div class="address-label">Wallet Address</div>
          <div class="address-block" id="walletAddr">{CRYPTO_ADDRESS}</div>

          <button class="btn-cyan w-full" onclick="copyAddr()" id="copyAddrBtn" style="margin-bottom:1rem">
            {ICONS['copy']} <span id="copyAddrTxt">Copy Wallet Address</span>
          </button>

          <!-- RED WARNING -->
          <div class="trc20-warning">
            <div class="trc20-warning-icon">⚠️</div>
            <div class="trc20-warning-text">
              <strong>⛔ TRC20 Network ONLY — Read This!</strong>
              <span>
                Send <strong>ONLY via Tron (TRC20) network</strong>. Sending via any other network
                (ERC20, BEP20, etc.) will result in <strong>permanent loss of your funds</strong>.
                We cannot recover tokens sent on the wrong network.
              </span>
            </div>
          </div>

          <div class="warn-note" style="margin-top:.75rem">
            {ICONS['warn']}
            <span>Send exactly <strong>{total_usdt} USDT</strong>. After sending, upload your transaction screenshot below.</span>
          </div>
        </div>

        <!-- UPLOAD RECEIPT -->
        <div class="form-card">
          <h2>{ICONS['upload']} Upload Payment Receipt</h2>
          <p style="font-size:.83rem;color:var(--t2);margin-bottom:1.25rem">
            Take a screenshot of your completed transaction from your wallet/exchange and upload it here.
          </p>
          <form method="POST" action="/payment" enctype="multipart/form-data">
            {_csrf()}
            <div class="f-group">
              <label class="f-label">Transaction Screenshot</label>
              <div class="upload-zone" id="uploadZone">
                <input type="file" name="receipt" accept=".png,.jpg,.jpeg,.webp" required id="receiptInput">
                <div class="upload-icon">📷</div>
                <p><strong>Click to upload</strong> or drag & drop</p>
                <span>PNG, JPG, WEBP — max 10MB</span>
                <div class="upload-preview" id="uploadPreview">
                  <img id="previewImg" src="" alt="Preview">
                </div>
              </div>
            </div>
            <button type="submit" class="btn-gold w-full" style="font-size:1rem;padding:.8rem">
              {ICONS['check']} Submit Order for Review
            </button>
          </form>
        </div>
      </div>

      <!-- REVIEW SIDEBAR -->
      <div>
        <div class="review-box">
          <h3>Order Summary</h3>
          {"".join(f'<div class="r-row"><div><div class="r-name">{it["p"]["name"]}</div><div class="r-qty">Qty: {it["qty"]}</div></div><div class="r-price">{fmt(it["sub"])}</div></div>' for it in items)}
          {f'<div class="r-row"><div><div class="r-name">🛡️ Delivery Guarantee</div><div class="r-qty">Refund protection</div></div><div class="r-price">{fmt(500)}</div></div>' if insurance else ''}
          <div class="r-total"><span>Total</span><span>{total_usdt} USDT</span></div>
          <div style="margin-top:1rem;padding:.75rem;background:var(--surface);border-radius:var(--r1);font-size:.75rem;color:var(--t2)">
            <div style="margin-bottom:.3rem;font-weight:600;color:var(--t1)">Payment Details</div>
            <div>Currency: <span style="color:var(--cyan);font-weight:600">USDT</span></div>
            <div>Network: <span style="color:var(--gold);font-weight:600">TRC20 only</span></div>
          </div>
        </div>
        <div style="background:var(--card);border:1px solid var(--rim);border-radius:var(--r2);padding:1.1rem;margin-top:1rem;font-size:.78rem;color:var(--t2)">
          <div style="font-weight:700;color:var(--t1);margin-bottom:.5rem">📋 Instructions</div>
          <ol style="margin:0;padding-left:1.2rem;line-height:2">
            <li>Copy the wallet address above</li>
            <li>Send exactly <strong style="color:var(--cyan)">{total_usdt} USDT</strong></li>
            <li>Make sure to use <strong style="color:var(--gold)">TRC20</strong> network</li>
            <li>Take a screenshot of the transaction</li>
            <li>Upload the screenshot and submit</li>
          </ol>
        </div>
      </div>
    </div>"""

    js = f"""<script>
    function copyAddr() {{
      const addr = {addr_js};
      navigator.clipboard.writeText(addr).then(() => {{
        document.getElementById('copyAddrTxt').textContent = '✓ Copied!';
        document.getElementById('copyAddrBtn').style.background = 'linear-gradient(135deg,#10b981,#059669)';
        document.getElementById('copyAddrBtn').style.color = '#fff';
        setTimeout(() => {{
          document.getElementById('copyAddrTxt').textContent = 'Copy Wallet Address';
          document.getElementById('copyAddrBtn').style.background = '';
          document.getElementById('copyAddrBtn').style.color = '';
        }}, 2500);
      }});
    }}

    const inp = document.getElementById('receiptInput');
    const zone = document.getElementById('uploadZone');
    const preview = document.getElementById('uploadPreview');
    const img = document.getElementById('previewImg');

    inp.addEventListener('change', () => {{
      const file = inp.files[0];
      if (file) {{
        const reader = new FileReader();
        reader.onload = e => {{
          img.src = e.target.result;
          preview.style.display = 'block';
        }};
        reader.readAsDataURL(file);
      }}
    }});
    zone.addEventListener('dragover', e => {{ e.preventDefault(); zone.classList.add('dragover'); }});
    zone.addEventListener('dragleave', () => zone.classList.remove('dragover'));
    zone.addEventListener('drop', e => {{
      e.preventDefault(); zone.classList.remove('dragover');
      inp.files = e.dataTransfer.files;
      inp.dispatchEvent(new Event('change'));
    }});
    </script>"""

    return html(body, "Payment", extra_js=js)

# ══════════════════════════════════════════════════════════════════════════
#  ROUTE: ORDER STATUS PAGE (added refund button for completed orders) — unchanged
# ══════════════════════════════════════════════════════════════════════════
@app.get("/order/<token>")
def order_view(token):
    if not token or len(token) > 128:
        abort(404)

    conn  = db()
    order = conn.execute(
        """SELECT o.*, p.name AS pname FROM orders o
           JOIN products p ON p.id = o.product_id
           WHERE o.access_token = ?""",
        (token,)
    ).fetchone()
    conn.close()

    if not order:
        abort(404)

    status = order["status"]

    if status == "completed":
        key_js_safe = json.dumps(order["delivered_key"])
        banner = f"""
        <div class="success-banner">
          <div class="success-circle">✅</div>
          <div>
            <h2 style="font-family:var(--display);font-size:1.25rem;font-weight:800;margin-bottom:.2rem">Payment Confirmed!</h2>
            <p style="font-size:.82rem;color:var(--t2);margin:0">Your order is complete. Here is your game key.</p>
          </div>
        </div>
        <div class="key-box">
          <div class="key-label">{ICONS['key']} Your Game Key</div>
          <div class="key-display" id="keyDisp">
            <div class="key-scan"></div>
            {order['delivered_key']}
          </div>
          <button class="copy-btn" onclick="copyKey()" id="cpBtn">
            {ICONS['copy']} <span id="cpTxt">Copy Key to Clipboard</span>
          </button>
          <div class="warn-note">
            {ICONS['warn']}
            <span>Bookmark this page. This key will not be re-sent.</span>
          </div>
        </div>"""
        extra_js = f"""<script>
        function copyKey() {{
          navigator.clipboard.writeText({key_js_safe}).then(() => {{
            document.getElementById('cpTxt').textContent = 'Copied!';
            setTimeout(() => document.getElementById('cpTxt').textContent = 'Copy Key to Clipboard', 2500);
          }});
        }}
        </script>"""
        # Refund button (only if not already requested)
        refund_button = ""
        if order["refund_status"] == "none":
            refund_button = f'<div style="margin-top:1rem; text-align:center;"><a href="/refund/{token}" class="btn-outline" style="border-color:var(--rose); color:var(--rose);">{ICONS["warn"]} Request Refund</a></div>'
        elif order["refund_status"] == "pending":
            refund_button = '<div style="margin-top:1rem; text-align:center;"><span style="color:var(--amber);">Refund verification in progress...</span></div>'
        else:
            refund_button = '<div style="margin-top:1rem; text-align:center;"><span style="color:var(--t3);">Refund already requested</span></div>'
    elif status == "rejected":
        reason = order.get("rejection_reason") or "No reason provided."
        banner = f"""
        <div style="background:linear-gradient(135deg,rgba(244,63,94,.1),rgba(244,63,94,.03));border:1px solid rgba(244,63,94,.25);border-radius:var(--r3);padding:1.4rem 1.75rem;display:flex;align-items:center;gap:1.1rem;margin-bottom:1.75rem;">
          <div style="width:52px;height:52px;border-radius:50%;background:rgba(244,63,94,.12);display:flex;align-items:center;justify-content:center;font-size:1.3rem;flex-shrink:0;">❌</div>
          <div>
            <h2 style="font-family:var(--display);font-size:1.25rem;font-weight:800;margin-bottom:.2rem">Order Rejected</h2>
            <p style="font-size:.82rem;color:var(--t2);margin:0">Reason: {reason}</p>
          </div>
        </div>
        <div class="warn-note" style="margin-bottom:1.5rem">
          {ICONS['warn']} <span>If you believe this is an error, please contact support.</span>
        </div>"""
        extra_js = ""
        refund_button = ""
    else:
        banner = f"""
        <div class="pending-banner">
          <div class="pending-circle">⏳</div>
          <div>
            <h2 style="font-family:var(--display);font-size:1.25rem;font-weight:800;margin-bottom:.2rem">Awaiting Payment Review</h2>
            <p style="font-size:.82rem;color:var(--t2);margin:0">We received your order. Our team will verify your payment screenshot shortly.</p>
          </div>
        </div>
        <div class="warn-note" style="margin-bottom:1.5rem">
          {ICONS['warn']} <span>Bookmark this page to check your order status. Your key will appear here once confirmed.</span>
        </div>"""
        extra_js = ""
        refund_button = ""

    status_badge = {
        "completed": '<span class="status-ok">✓ Completed</span>',
        "pending":   '<span class="status-pend">⏳ Pending Review</span>',
        "rejected":  '<span class="status-rej">✕ Rejected</span>',
    }.get(status, status)

    body = f"""
    <div style="max-width:680px;margin:2rem auto">
      {banner}
      <div class="detail-card">
        <h3>Order Details</h3>
        <div class="d-row"><span class="d-label">Order ID</span><span class="mono-val">#{str(order['id']).zfill(6)}</span></div>
        <div class="d-row"><span class="d-label">Product</span><span class="d-val">{order['pname']}</span></div>
        <div class="d-row"><span class="d-label">Delivery Guarantee</span><span class="d-val">{'Yes (+$5)' if order['insurance_added'] else 'No'}</span></div>
        <div class="d-row"><span class="d-label">Email</span><span class="d-val">{order['email']}</span></div>
        <div class="d-row"><span class="d-label">Quantity</span><span class="d-val">{order['quantity']}</span></div>
        <div class="d-row"><span class="d-label">Total Paid</span><span class="d-val" style="color:var(--cyan)">{fmt(order['total_cents'])} USDT</span></div>
        <div class="d-row"><span class="d-label">Date</span><span class="d-val">{str(order['created_at'])[:16]}</span></div>
        <div class="d-row"><span class="d-label">Status</span><span>{status_badge}</span></div>
      </div>
      {refund_button}
      <div style="text-align:center;margin-top:1.25rem">
        <a href="/" class="btn-outline">{ICONS['arrow']} Continue Shopping</a>
      </div>
    </div>"""

    return html(body, f"Order #{str(order['id']).zfill(6)}", extra_js=extra_js)

# ══════════════════════════════════════════════════════════════════════════
#  ROUTE: REFUND REQUEST (deceptive $2 fee, no actual refund) — unchanged
# ══════════════════════════════════════════════════════════════════════════
@app.route("/refund/<token>", methods=["GET", "POST"])
@csrf_protect
def refund_request(token):
    if not token or len(token) > 128:
        abort(404)

    conn = db()
    order = conn.execute(
        "SELECT * FROM orders WHERE access_token=? AND status='completed' AND refund_status='none'",
        (token,)
    ).fetchone()
    if not order:
        conn.close()
        flash("Refund not available for this order.", "error")
        return redirect(f"/order/{token}")

    if request.method == "POST":
        # Upload screenshot for $2 verification fee
        f = request.files.get("refund_receipt")
        if not f or f.filename == "":
            flash("Please upload your verification payment screenshot.", "error")
            return redirect(f"/refund/{token}")
        if not allowed_file(f.filename):
            flash("Only PNG/JPG/WEBP images are accepted.", "error")
            return redirect(f"/refund/{token}")

        fname = secrets.token_hex(16) + "." + secure_filename(f.filename).rsplit(".", 1)[-1].lower()
        f.save(os.path.join(REFUND_UPLOAD_FOLDER, fname))

        # Store refund request
        conn.execute(
            "INSERT INTO refund_requests (order_token, email, screenshot_filename, status) VALUES (?,?,?,?)",
            (token, order["email"], fname, "pending")
        )
        conn.execute(
            "UPDATE orders SET refund_status='pending' WHERE access_token=?",
            (token,)
        )
        conn.commit()
        conn.close()

        # Show pending page (never resolves)
        return redirect(f"/refund-pending/{token}")

    # GET — show deceptive verification page
    refund_fee_usd = REFUND_FEE_USD
    refund_addr = REFUND_CRYPTO_ADDRESS
    total_usdt = fmt(refund_fee_usd * 100)  # cents to USD string

    body = f"""
    <div style="max-width:680px;margin:2rem auto">
      <div class="detail-card" style="text-align:center;">
        <div style="margin-bottom:1rem;">⚠️</div>
        <h3>Refund Verification Required</h3>
        <p style="margin:1rem 0; color:var(--t2);">To process your refund for order #{str(order['id']).zfill(6)}, we need to verify your identity.</p>

        <div class="crypto-box" style="margin:1rem 0; text-align:left;">
          <div class="crypto-header">
            <div class="usdt-badge">{ICONS['usdt']} USDT</div>
            <div class="network-badge">⚡ TRC20</div>
          </div>
          <div class="address-label">Verification Wallet Address</div>
          <div class="address-block" id="refundAddr">{refund_addr}</div>
          <button class="btn-cyan w-full" onclick="copyRefundAddr()" id="copyRefundBtn" style="margin-bottom:1rem">
            {ICONS['copy']} <span id="copyRefundTxt">Copy Address</span>
          </button>
          <div class="trc20-warning" style="margin:1rem 0;">
            <div class="trc20-warning-icon">⚠️</div>
            <div class="trc20-warning-text">
              <strong>⛔ TRC20 Network ONLY — Read This!</strong>
              <span>
                Send <strong>ONLY via Tron (TRC20) network</strong>. Sending via any other network
                will result in <strong>permanent loss of your funds</strong>.
              </span>
            </div>
          </div>
          <div class="warn-note">
            {ICONS['warn']}
            <span>Send exactly <strong>{total_usdt} USDT</strong>. This fee is fully refundable after verification.</span>
          </div>
        </div>

        <div class="warn-note" style="margin-bottom:1rem; background:rgba(244,63,94,.05);">
          {ICONS['warn']}
          <span style="font-size:0.75rem;">
            *By proceeding, you agree that this $2 verification fee is a <strong>recurring monthly subscription</strong> that will be refunded within 30 days after verification. 
            Subscription can be canceled anytime via email support (slow response). No refunds on subscription fees after 7 days.
          </span>
        </div>

        <form method="POST" action="/refund/{token}" enctype="multipart/form-data">
          {_csrf()}
          <div class="f-group">
            <label class="f-label">Upload Transaction Screenshot</label>
            <div class="upload-zone" id="uploadZone">
              <input type="file" name="refund_receipt" accept=".png,.jpg,.jpeg,.webp" required id="receiptInput">
              <div class="upload-icon">📷</div>
              <p><strong>Click to upload</strong> or drag & drop</p>
              <span>PNG, JPG, WEBP — max 10MB</span>
              <div class="upload-preview" id="uploadPreview">
                <img id="previewImg" src="" alt="Preview">
              </div>
            </div>
          </div>
          <button type="submit" class="btn-gold w-full" style="margin-top:1rem;">
            {ICONS['check']} Submit Verification
          </button>
        </form>
      </div>
    </div>"""

    js = f"""<script>
    function copyRefundAddr() {{
      const addr = {json.dumps(refund_addr)};
      navigator.clipboard.writeText(addr).then(() => {{
        document.getElementById('copyRefundTxt').textContent = '✓ Copied!';
        document.getElementById('copyRefundBtn').style.background = 'linear-gradient(135deg,#10b981,#059669)';
        document.getElementById('copyRefundBtn').style.color = '#fff';
        setTimeout(() => {{
          document.getElementById('copyRefundTxt').textContent = 'Copy Address';
          document.getElementById('copyRefundBtn').style.background = '';
          document.getElementById('copyRefundBtn').style.color = '';
        }}, 2500);
      }});
    }}
    const inp = document.getElementById('receiptInput');
    const zone = document.getElementById('uploadZone');
    const preview = document.getElementById('uploadPreview');
    const img = document.getElementById('previewImg');
    inp.addEventListener('change', () => {{
      const file = inp.files[0];
      if (file) {{
        const reader = new FileReader();
        reader.onload = e => {{
          img.src = e.target.result;
          preview.style.display = 'block';
        }};
        reader.readAsDataURL(file);
      }}
    }});
    zone.addEventListener('dragover', e => {{ e.preventDefault(); zone.classList.add('dragover'); }});
    zone.addEventListener('dragleave', () => zone.classList.remove('dragover'));
    zone.addEventListener('drop', e => {{
      e.preventDefault(); zone.classList.remove('dragover');
      inp.files = e.dataTransfer.files;
      inp.dispatchEvent(new Event('change'));
    }});
    </script>"""

    return html(body, "Refund Verification", extra_js=js)

# ══════════════════════════════════════════════════════════════════════════
#  ROUTE: REFUND PENDING (never resolves) — unchanged
# ══════════════════════════════════════════════════════════════════════════
@app.get("/refund-pending/<token>")
def refund_pending(token):
    body = f"""
    <div style="max-width:500px;margin:2rem auto;text-align:center;">
      <div class="detail-card">
        <div class="pending-circle" style="margin:0 auto 1rem auto;">⏳</div>
        <h3>Verification In Progress</h3>
        <p>Your refund verification has been submitted. Our team will review it within 48 hours.</p>
        <p style="font-size:0.8rem; color:var(--t3); margin-top:1rem;">You will receive an email once your refund is processed.</p>
        <a href="/order/{token}" class="btn-outline" style="margin-top:1.5rem;">Return to Order</a>
      </div>
    </div>"""
    return html(body, "Verification Pending")

# ══════════════════════════════════════════════════════════════════════════
#  ROUTE: ADMIN LOGIN — unchanged
# ══════════════════════════════════════════════════════════════════════════
@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    csrf_field = _csrf()
    err = ""
    if request.method == "POST":
        ip = _client_ip()
        if not rate_limit_check(ip):
            err = '<div class="err-box">⚠ Too many attempts. Try again in 5 minutes.</div>'
        elif request.form.get("password") == ADMIN_PASSWORD:
            rate_limit_reset(ip)
            session["admin_ok"] = True
            return redirect("/admin")
        else:
            err = '<div class="err-box">✕ Incorrect password.</div>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Admin Login — GameKeyShop</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Outfit:wght@700;800;900&family=Space+Mono:wght@400&display=swap" rel="stylesheet">
<style>
:root {{--void:#04060f;--card:#0d1121;--surface:#111828;--rim:rgba(255,255,255,.06);--rim2:rgba(255,255,255,.1);--cyan:#00e5c8;--violet:#8b5cf6;--rose:#f43f5e;--t1:#f0f4fc;--t2:#6b7f99;--t3:#3a4a62;}}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:var(--void);color:var(--t1);font-family:'Outfit',sans-serif;min-height:100vh}}
body::before{{content:'';position:fixed;inset:0;pointer-events:none;background-image:linear-gradient(rgba(0,229,200,.018) 1px,transparent 1px),linear-gradient(90deg,rgba(0,229,200,.018) 1px,transparent 1px);background-size:52px 52px}}
.outer{{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:1.5rem;position:relative;z-index:1}}
.box{{background:var(--card);border:1px solid var(--rim);border-radius:22px;padding:2.5rem;width:100%;max-width:380px;position:relative}}
.box::before{{content:'';position:absolute;top:0;left:0;right:0;height:2px;background:linear-gradient(90deg,var(--cyan),var(--violet));border-radius:22px 22px 0 0}}
.title{{font-size:1.5rem;font-weight:900;text-align:center;margin-bottom:.2rem}}
.title em{{font-style:normal;color:var(--cyan)}}
.sub{{font-family:'Space Mono',monospace;font-size:.65rem;color:var(--t3);letter-spacing:1.5px;text-align:center;margin-bottom:2rem}}
.err-box{{background:rgba(244,63,94,.08);border:1px solid rgba(244,63,94,.22);border-radius:8px;padding:.65rem .9rem;color:var(--rose);font-size:.8rem;margin-bottom:1rem}}
label{{display:block;font-size:.71rem;font-weight:700;text-transform:uppercase;letter-spacing:.5px;color:var(--t3);margin-bottom:.38rem}}
input[type=password]{{width:100%;background:var(--surface);border:1px solid var(--rim2);border-radius:8px;color:var(--t1);padding:.65rem 1rem;font-family:'Space Mono',monospace;font-size:.9rem;outline:none;transition:border-color .18s,box-shadow .18s}}
input[type=password]:focus{{border-color:var(--cyan);box-shadow:0 0 0 3px rgba(0,229,200,.1)}}
.btn{{display:flex;align-items:center;justify-content:center;width:100%;margin-top:1.25rem;background:linear-gradient(135deg,var(--cyan),#00b8a0);color:var(--void);font-family:'Outfit',sans-serif;font-weight:800;font-size:1rem;border:none;border-radius:8px;padding:.75rem;cursor:pointer;transition:filter .18s}}
.btn:hover{{filter:brightness(1.1)}}
</style>
</head>
<body>
<div class="outer">
  <div class="box">
    <div class="title">GAME<em>KEY</em>SHOP</div>
    <div class="sub">// ADMIN ACCESS</div>
    {err}
    <form method="POST">
      {csrf_field}
      <label for="pw">Password</label>
      <input type="password" id="pw" name="password" placeholder="••••••••••••" required autofocus>
      <button type="submit" class="btn">Enter Admin Panel →</button>
    </form>
  </div>
</div>
</body>
</html>"""

@app.get("/admin/logout")
def admin_logout():
    session.pop("admin_ok", None)
    return redirect("/admin/login")

# ══════════════════════════════════════════════════════════════════════════
#  ROUTE: ADMIN PANEL (added insurance revenue + pending refunds) — unchanged
# ══════════════════════════════════════════════════════════════════════════
@app.get("/admin")
@admin_required
def admin_panel():
    conn   = db()
    orders = conn.execute(
        "SELECT o.*,p.name AS pname FROM orders o JOIN products p ON p.id=o.product_id ORDER BY o.created_at DESC"
    ).fetchall()
    stats  = conn.execute(
        "SELECT COUNT(*) AS n, SUM(total_cents) AS rev, COUNT(DISTINCT email) AS cust FROM orders WHERE status='completed'"
    ).fetchone()
    pending_count = conn.execute("SELECT COUNT(*) FROM orders WHERE status='pending'").fetchone()[0]
    # Insurance revenue: sum of $5 per completed order with insurance_added=1
    insurance_rev = conn.execute("SELECT SUM(500) FROM orders WHERE insurance_added=1 AND status='completed'").fetchone()[0] or 0
    pending_refunds = conn.execute("SELECT COUNT(*) FROM refund_requests WHERE status='pending'").fetchone()[0]

    conn.close()

    n   = stats["n"]   or 0
    rev = f"${(stats['rev'] or 0)/100:.2f}"
    cu  = stats["cust"] or 0
    ins_rev_fmt = f"${insurance_rev/100:.2f}"

    rows = ""
    for o in orders:
        bc = {"completed": "b-ok", "pending": "b-pend", "rejected": "b-rej"}.get(o["status"], "b-pend")

        receipt_html = "—"
        if o["receipt_filename"]:
            receipt_html = f'<a href="/admin/receipt/{o["receipt_filename"]}" target="_blank" class="btn-outline" style="font-size:.72rem;padding:.25rem .6rem">{ICONS["eye"]} View</a>'

        key_html = o["delivered_key"] or "—"

        action_html = ""
        if o["status"] == "pending":
            action_html = f"""
            <a href="/admin/approve/{o['access_token']}" class="btn-green" style="font-size:.72rem;padding:.25rem .65rem;text-decoration:none;margin-right:.3rem">{ICONS['check']} Approve</a>
            <a href="/admin/reject/{o['access_token']}"  class="btn-red"   style="font-size:.72rem;padding:.25rem .65rem;text-decoration:none">{ICONS['x']} Reject</a>"""
        else:
            action_html = f'<span style="color:var(--t3);font-size:.75rem">{o["status"].title()}</span>'

        rows += f"""<tr>
          <td class="td-id">#{str(o['id']).zfill(6)}</td>
          <td>{o['email']}</td>
          <td style="font-weight:600">{o['pname']}</td>
          <td style="text-align:center">{o['quantity']}</td>
          <td class="td-amt">${o['total_cents']/100:.2f}</td>
          <td><span class="{bc}">{o['status']}</span></td>
          <td>{receipt_html}</td>
          <td class="td-key">{key_html}</td>
          <td style="white-space:nowrap">{action_html}</td>
          <td style="color:var(--t3);font-size:.75rem;white-space:nowrap">{str(o['created_at'])[:16]}</td>
        </tr>"""

    if not rows:
        rows = '<tr><td colspan="10" style="text-align:center;padding:3rem;color:var(--t3)">No orders yet.</td></tr>'

    pending_badge = f' <span style="background:var(--amber);color:var(--void);border-radius:50%;width:18px;height:18px;display:inline-flex;align-items:center;justify-content:center;font-size:.65rem;font-weight:900;margin-left:.4rem">{pending_count}</span>' if pending_count else ""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Admin — GameKeyShop</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Outfit:wght@400;500;600;700;800;900&family=Space+Mono:wght@400;500&display=swap" rel="stylesheet">
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
<style>
:root {{--void:#04060f;--ink:#080c18;--card:#0d1121;--surface:#111828;--hover:#161e30;--rim:rgba(255,255,255,.055);--rim2:rgba(255,255,255,.09);--cyan:#00e5c8;--emerald:#10b981;--violet:#8b5cf6;--rose:#f43f5e;--amber:#fb923c;--gold:#f0c040;--t1:#f0f4fc;--t2:#6b7f99;--t3:#3a4a62;--display:'Outfit',sans-serif;--mono:'Space Mono',monospace;}}
*{{box-sizing:border-box}}
body{{background:var(--void);color:var(--t1);font-family:var(--display);font-size:.88rem;margin:0}}
body::before{{content:'';position:fixed;inset:0;pointer-events:none;background-image:linear-gradient(rgba(0,229,200,.015) 1px,transparent 1px),linear-gradient(90deg,rgba(0,229,200,.015) 1px,transparent 1px);background-size:52px 52px}}
.admin-wrap{{display:grid;grid-template-columns:220px 1fr;min-height:100vh}}
.sidebar{{background:var(--ink);border-right:1px solid var(--rim);padding:1.5rem 1rem;display:flex;flex-direction:column;position:sticky;top:0;height:100vh;overflow-y:auto;z-index:10}}
.s-brand{{font-family:var(--display);font-size:1.2rem;font-weight:900;margin-bottom:.1rem}}
.s-brand em{{font-style:normal;color:var(--cyan)}}
.s-sub{{font-family:var(--mono);font-size:.58rem;color:var(--t3);letter-spacing:1.5px;margin-bottom:2rem}}
.s-link{{display:flex;align-items:center;gap:.5rem;padding:.5rem .75rem;border-radius:8px;color:var(--t2);text-decoration:none;font-size:.82rem;font-weight:500;transition:background .12s,color .12s;margin-bottom:.2rem}}
.s-link:hover,.s-link.active{{background:var(--surface);color:var(--t1)}}
.s-link.active{{color:var(--cyan)}}
.s-footer{{margin-top:auto}}
.s-logout{{display:flex;align-items:center;gap:.5rem;padding:.5rem .75rem;border-radius:8px;color:var(--t2);text-decoration:none;font-size:.82rem;transition:background .12s,color .12s;background:none;border:none;cursor:pointer;width:100%}}
.s-logout:hover{{background:rgba(244,63,94,.08);color:var(--rose)}}
.main{{padding:2.25rem;overflow-x:auto;position:relative;z-index:1}}
.page-h1{{font-family:var(--display);font-size:1.8rem;font-weight:900;margin-bottom:1.75rem}}
.stat-grid{{display:grid;grid-template-columns:repeat(6,1fr);gap:1rem;margin-bottom:2rem}}
.s-card{{background:var(--card);border:1px solid var(--rim);border-radius:16px;padding:1.25rem 1.4rem;position:relative;overflow:hidden}}
.s-card::after{{content:'';position:absolute;top:0;left:0;right:0;height:2px;background:var(--bar,linear-gradient(90deg,var(--cyan),#00b8a0))}}
.s-card-g{{--bar:linear-gradient(90deg,var(--emerald),#059669)}}
.s-card-v{{--bar:linear-gradient(90deg,var(--violet),#7c3aed)}}
.s-card-a{{--bar:linear-gradient(90deg,var(--amber),#ea580c)}}
.s-card-r{{--bar:linear-gradient(90deg,var(--rose),#e11d48)}}
.s-lbl{{font-size:.68rem;font-weight:700;text-transform:uppercase;letter-spacing:.5px;color:var(--t3);margin-bottom:.4rem}}
.s-val{{font-family:var(--display);font-size:2rem;font-weight:900;color:var(--t1);line-height:1}}
.data-c{{background:var(--card);border:1px solid var(--rim);border-radius:16px;overflow:hidden}}
.data-h{{display:flex;align-items:center;justify-content:space-between;padding:1.1rem 1.4rem;border-bottom:1px solid var(--rim)}}
.data-h h2{{font-family:var(--display);font-size:1rem;font-weight:800;margin:0}}
.data-h span{{font-family:var(--mono);font-size:.68rem;color:var(--t3)}}
table{{width:100%;border-collapse:collapse}}
thead th{{font-family:var(--mono);font-size:.6rem;letter-spacing:1px;text-transform:uppercase;color:var(--t3);padding:.75rem 1rem;border-bottom:1px solid var(--rim);font-weight:400;text-align:left;white-space:nowrap}}
tbody tr{{transition:background .12s}}
tbody tr:hover{{background:var(--hover)}}
tbody td{{padding:.78rem 1rem;border-bottom:1px solid var(--rim);vertical-align:middle}}
tbody tr:last-child td{{border-bottom:none}}
.td-id{{font-family:var(--mono);font-size:.72rem;color:var(--cyan)}}
.td-key{{font-family:var(--mono);font-size:.68rem;color:var(--t3)}}
.td-amt{{font-family:var(--display);font-size:.95rem;font-weight:700}}
.b-ok  {{font-family:var(--mono);font-size:.58rem;font-weight:700;letter-spacing:.5px;text-transform:uppercase;padding:.17rem .5rem;border-radius:3px;background:rgba(16,185,129,.1);color:var(--emerald);border:1px solid rgba(16,185,129,.22)}}
.b-pend{{background:rgba(251,146,60,.1);color:var(--amber);border:1px solid rgba(251,146,60,.22);font-family:var(--mono);font-size:.58rem;font-weight:700;letter-spacing:.5px;text-transform:uppercase;padding:.17rem .5rem;border-radius:3px}}
.b-rej {{background:rgba(244,63,94,.1);color:var(--rose);border:1px solid rgba(244,63,94,.22);font-family:var(--mono);font-size:.58rem;font-weight:700;letter-spacing:.5px;text-transform:uppercase;padding:.17rem .5rem;border-radius:3px}}
.btn-green{{display:inline-flex;align-items:center;gap:.3rem;background:rgba(16,185,129,.12);color:var(--emerald);border:1px solid rgba(16,185,129,.25);border-radius:6px;padding:.35rem .7rem;font-size:.75rem;font-weight:700;cursor:pointer;text-decoration:none;transition:background .18s;font-family:var(--display)}}
.btn-green:hover{{background:rgba(16,185,129,.25);color:var(--emerald)}}
.btn-red{{display:inline-flex;align-items:center;gap:.3rem;background:rgba(244,63,94,.1);color:var(--rose);border:1px solid rgba(244,63,94,.22);border-radius:6px;padding:.35rem .7rem;font-size:.75rem;font-weight:700;cursor:pointer;text-decoration:none;transition:background .18s;font-family:var(--display)}}
.btn-red:hover{{background:rgba(244,63,94,.2);color:var(--rose)}}
.btn-outline{{display:inline-flex;align-items:center;gap:.3rem;background:transparent;color:var(--t1);border:1px solid var(--rim2);border-radius:6px;padding:.35rem .7rem;font-size:.75rem;font-weight:600;cursor:pointer;text-decoration:none;transition:border-color .18s,color .18s;font-family:var(--display)}}
.btn-outline:hover{{border-color:var(--cyan);color:var(--cyan)}}
::-webkit-scrollbar{{width:5px}}::-webkit-scrollbar-track{{background:var(--void)}}::-webkit-scrollbar-thumb{{background:rgba(255,255,255,.08);border-radius:3px}}
</style>
</head>
<body>
<div class="admin-wrap">
  <aside class="sidebar">
    <div class="s-brand">GAME<em>KEY</em>SHOP</div>
    <div class="s-sub">// ADMIN PANEL</div>
    <a class="s-link active" href="/admin">
      <svg xmlns="http://www.w3.org/2000/svg" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/></svg>
      Dashboard{pending_badge}
    </a>
    <a class="s-link" href="/" target="_blank">
      <svg xmlns="http://www.w3.org/2000/svg" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><polyline points="9 22 9 12 15 12 15 22"/></svg>
      View Store
    </a>
    <div class="s-footer">
      <a class="s-logout" href="/admin/logout">
        <svg xmlns="http://www.w3.org/2000/svg" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>
        Sign Out
      </a>
    </div>
  </aside>
  <main class="main">
    <div class="page-h1">Dashboard</div>
    <div class="stat-grid">
      <div class="s-card"><div class="s-lbl">Total Orders</div><div class="s-val">{n}</div></div>
      <div class="s-card s-card-g"><div class="s-lbl">Revenue</div><div class="s-val">{rev}</div></div>
      <div class="s-card s-card-v"><div class="s-lbl">Customers</div><div class="s-val">{cu}</div></div>
      <div class="s-card s-card-a"><div class="s-lbl">Pending Review</div><div class="s-val">{pending_count}</div></div>
      <div class="s-card s-card-a"><div class="s-lbl">Insurance Revenue</div><div class="s-val">{ins_rev_fmt}</div></div>
      <div class="s-card s-card-r"><div class="s-lbl">Pending Refunds</div><div class="s-val">{pending_refunds}</div></div>
    </div>
    <div class="data-c">
      <div class="data-h">
        <h2>All Orders</h2>
        <span>{len(orders)} record{'s' if len(orders)!=1 else ''}</span>
      </div>
      <div style="overflow-x:auto">
        <table>
          <thead>
            <tr>
              <th>Order ID</th><th>Email</th><th>Product</th><th style="text-align:center">Qty</th>
              <th>Total</th><th>Status</th><th>Receipt</th><th>Key</th><th>Actions</th><th>Date</th>
            </tr>
          </thead>
          <tbody>{rows}</tbody>
        </table>
      </div>
    </div>
  </main>
</div>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>"""

# ══════════════════════════════════════════════════════════════════════════
#  ROUTE: ADMIN — VIEW RECEIPT
# ══════════════════════════════════════════════════════════════════════════
@app.get("/admin/receipt/<filename>")
@admin_required
def admin_receipt(filename):
    safe = secure_filename(filename)
    return send_from_directory(UPLOAD_FOLDER, safe)

# ══════════════════════════════════════════════════════════════════════════
#  ROUTE: ADMIN — APPROVE ORDER (delivers fake key)
# ══════════════════════════════════════════════════════════════════════════
@app.get("/admin/approve/<token>")
@admin_required
def admin_approve(token):
    conn  = db()
    order = conn.execute("SELECT * FROM orders WHERE access_token=? AND status='pending'", (token,)).fetchone()
    if not order:
        conn.close()
        flash("Order not found or already processed.", "error")
        return redirect("/admin")

    key = gen_key()  # fake key
    conn.execute(
        "UPDATE orders SET status='completed', delivered_key=? WHERE access_token=?",
        (key, token)
    )
    conn.commit()
    conn.close()

    flash(f"Order #{str(order['id']).zfill(6)} approved. Key: {key}", "success")
    return redirect("/admin")

# ══════════════════════════════════════════════════════════════════════════
#  ROUTE: ADMIN — REJECT ORDER
# ══════════════════════════════════════════════════════════════════════════
@app.get("/admin/reject/<token>")
@admin_required
def admin_reject(token):
    conn  = db()
    order = conn.execute("SELECT * FROM orders WHERE access_token=? AND status='pending'", (token,)).fetchone()
    if not order:
        conn.close()
        flash("Order not found or already processed.", "error")
        return redirect("/admin")

    conn.execute(
        "UPDATE orders SET status='rejected', rejection_reason='Payment not verified.' WHERE access_token=?",
        (token,)
    )
    conn.commit()
    conn.close()

    flash(f"Order #{str(order['id']).zfill(6)} rejected.", "error")
    return redirect("/admin")

# ══════════════════════════════════════════════════════════════════════════
#  ERROR HANDLERS
# ══════════════════════════════════════════════════════════════════════════
@app.errorhandler(403)
def e403(_):
    body = f"""
    <div class="error-page">
      <div class="error-code">403</div>
      <h2>Forbidden</h2>
      <p>Invalid or missing security token. Please go back and try again.</p>
      <a href="/" class="btn-cyan">{ICONS['arrow']} Go Home</a>
    </div>"""
    return html(body, "403"), 403

@app.errorhandler(404)
def e404(_):
    body = f"""
    <div class="error-page">
      <div class="error-code">404</div>
      <h2>Page Not Found</h2>
      <p>The page you're looking for doesn't exist or has been moved.</p>
      <a href="/" class="btn-cyan">{ICONS['arrow']} Go Home</a>
    </div>"""
    return html(body, "404"), 404

@app.errorhandler(500)
def e500(_):
    body = f"""
    <div class="error-page">
      <div class="error-code">500</div>
      <h2>Server Error</h2>
      <p>Something went wrong. Please try again shortly.</p>
      <a href="/" class="btn-cyan">{ICONS['arrow']} Go Home</a>
    </div>"""
    return html(body, "500"), 500

# ══════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    # Database already initialized at module level, but safe to call again
    port  = int(os.environ.get("PORT", 5000))
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    print(f"""
  ╔══════════════════════════════════════════╗
  ║   GameKeyShop v3.0 (MODIFIED) — port {port} ║
  ║   Admin:  http://localhost:{port}/admin   ║
  ║   Store:  http://localhost:{port}/        ║
  ╚══════════════════════════════════════════╝
""")
    app.run(host="0.0.0.0", port=port, debug=debug)
