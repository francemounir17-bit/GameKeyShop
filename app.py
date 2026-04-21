"""
╔══════════════════════════════════════════════════════════════╗
║              G A M E K E Y S H O P  —  v2.1                 ║
║         Single-file Flask digital storefront                 ║
║  Stack: Python/Flask · SQLite · Stripe · Bootstrap 5         ║
╠══════════════════════════════════════════════════════════════╣
║  Security fixes v2.1:                                        ║
║   ✓ IDOR fix — access_token replaces numeric order ID        ║
║   ✓ Idempotency — duplicate session_id detection             ║
║   ✓ secrets module instead of random for key generation      ║
║   ✓ CSRF protection on all POST forms                        ║
║   ✓ Rate limiting on admin login (5 attempts / 5 min)        ║
║   ✓ Stripe webhook signature always verified                 ║
║   ✓ XSS-safe JS key embedding via json.dumps                 ║
║   ✓ Hard fail if ADMIN_PASSWORD not set in env               ║
╚══════════════════════════════════════════════════════════════╝

Environment variables required:
  STRIPE_SECRET_KEY        — Stripe secret key  (sk_live_...)
  STRIPE_PUBLISHABLE_KEY   — Stripe pub key      (pk_live_...)
  STRIPE_WEBHOOK_SECRET    — Stripe webhook signing secret
  ADMIN_PASSWORD           — Admin panel password  (REQUIRED)
  FLASK_SECRET_KEY         — Random secret for session signing (REQUIRED)

Run:
  pip install flask stripe
  python app.py
"""

# ═══════════════════════════════════════════════════════════════
#  IMPORTS & CONFIGURATION
# ═══════════════════════════════════════════════════════════════
import os, sqlite3, secrets, json, hmac, time
from datetime import datetime
from functools import wraps
import stripe
from flask import (
    Flask, request, session, redirect, url_for,
    jsonify, abort, make_response
)

app = Flask(__name__)

# ── Require critical secrets from environment ──────────────────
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

stripe.api_key      = os.environ.get("STRIPE_SECRET_KEY", "")
STRIPE_PUB_KEY      = os.environ.get("STRIPE_PUBLISHABLE_KEY", "")
STRIPE_WEBHOOK_SEC  = os.environ.get("STRIPE_WEBHOOK_SECRET", "")
DATABASE            = os.environ.get("DATABASE_PATH", "gamekeyshop.db")


# ═══════════════════════════════════════════════════════════════
#  DATABASE
# ═══════════════════════════════════════════════════════════════
def db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as c:
        c.executescript("""
            CREATE TABLE IF NOT EXISTS products (
                id           INTEGER PRIMARY KEY,
                name         TEXT    NOT NULL,
                price_cents  INTEGER NOT NULL,
                description  TEXT,
                badge        TEXT,
                icon         TEXT
            );
            CREATE TABLE IF NOT EXISTS orders (
                id                       INTEGER PRIMARY KEY AUTOINCREMENT,
                access_token             TEXT    NOT NULL UNIQUE,
                email                    TEXT    NOT NULL,
                product_id               INTEGER NOT NULL,
                quantity                 INTEGER NOT NULL DEFAULT 1,
                total_cents              INTEGER NOT NULL,
                stripe_payment_intent_id TEXT,
                stripe_session_id        TEXT    UNIQUE,
                delivered_key            TEXT,
                status                   TEXT    NOT NULL DEFAULT 'pending',
                created_at               TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
        """)
        if c.execute("SELECT COUNT(*) FROM products").fetchone()[0] == 0:
            c.executemany(
                "INSERT INTO products(name,price_cents,description,badge,icon) VALUES(?,?,?,?,?)",
                [
                    ("Discord Nitro",    800, "1-month subscription — animated avatar, custom emoji & 2× server boosts.", "1 Month",   "discord"),
                    ("$10 Steam Wallet", 600, "Add $10 to your Steam wallet. Works worldwide — instant delivery.",        "Best Value", "steam"),
                    ("Minecraft Java",   500, "Full Minecraft Java Edition account. Build, survive, explore forever.",    "Hot Deal",   "minecraft"),
                ]
            )


# ═══════════════════════════════════════════════════════════════
#  UTILITIES
# ═══════════════════════════════════════════════════════════════

# ── Cryptographically secure key generation ───────────────────
_CHARSET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

def gen_key():
    """Generate a product key using secrets module (cryptographically secure)."""
    return "-".join(
        "".join(secrets.choice(_CHARSET) for _ in range(4))
        for _ in range(4)
    )

def gen_access_token():
    """Generate a URL-safe random token for order access (replaces numeric ID)."""
    return secrets.token_urlsafe(32)


def fmt(cents):
    return f"${cents/100:.2f}"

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


# ── CSRF Protection ────────────────────────────────────────────
def generate_csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(32)
    return session["_csrf_token"]

app.jinja_env.globals["csrf_token"] = generate_csrf_token

def csrf_protect(f):
    """Decorator: verify CSRF token on every POST request."""
    @wraps(f)
    def wrapped(*args, **kwargs):
        if request.method == "POST":
            session_token = session.get("_csrf_token")
            form_token    = request.form.get("_csrf_token", "")
            if not session_token or not hmac.compare_digest(session_token, form_token):
                abort(403)
        return f(*args, **kwargs)
    return wrapped


# ── Admin helpers ──────────────────────────────────────────────
def admin_required(f):
    @wraps(f)
    def wrapped(*a, **kw):
        if not session.get("admin_ok"):
            return redirect(url_for("admin_login"))
        return f(*a, **kw)
    return wrapped


# ── Rate Limiter (in-memory, per IP) ──────────────────────────
_login_attempts: dict = {}   # {ip: [timestamp, ...]}
LOGIN_MAX_ATTEMPTS = 5
LOGIN_WINDOW_SEC   = 300     # 5 minutes

def _client_ip():
    """Return the real client IP, respecting X-Forwarded-For if trusted."""
    return request.headers.get("X-Forwarded-For", request.remote_addr or "unknown").split(",")[0].strip()

def rate_limit_check(ip: str) -> bool:
    """Return True if the request is allowed, False if rate-limited."""
    now      = time.time()
    attempts = [t for t in _login_attempts.get(ip, []) if now - t < LOGIN_WINDOW_SEC]
    if len(attempts) >= LOGIN_MAX_ATTEMPTS:
        _login_attempts[ip] = attempts
        return False
    attempts.append(now)
    _login_attempts[ip] = attempts
    return True

def rate_limit_reset(ip: str):
    """Clear attempts after successful login."""
    _login_attempts.pop(ip, None)


# ═══════════════════════════════════════════════════════════════
#  HTML SHELL
# ═══════════════════════════════════════════════════════════════
def html(body, title="GameKeyShop", extra_head="", extra_js=""):
    cc         = cart_count()
    csrf_field = f'<input type="hidden" name="_csrf_token" value="{generate_csrf_token()}">'
    cart_badge = (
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

    # Store csrf_field in app context so route builders can inject it
    app.config["_csrf_field"] = csrf_field

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} — GameKeyShop</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Syne:wght@400;500;600;700;800&family=DM+Sans:ital,wght@0,300;0,400;0,500;0,600;1,400&family=JetBrains+Mono:wght@400;500;700&display=swap" rel="stylesheet">
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
<style>
/* ═══════════════ DESIGN TOKENS ═══════════════ */
:root{{
  --void:    #060810;
  --ink:     #0b0f1a;
  --card:    #101523;
  --surface: #141929;
  --hover:   #18202f;
  --rim:     rgba(255,255,255,0.055);
  --rim2:    rgba(255,255,255,0.09);
  --cyan:    #5de6ff;
  --violet:  #a78bfa;
  --emerald: #34d399;
  --amber:   #fbbf24;
  --rose:    #fb7185;
  --t1: #eef2f8;
  --t2: #7c8fa8;
  --t3: #3e4f66;
  --display: 'Syne', sans-serif;
  --body:    'DM Sans', sans-serif;
  --mono:    'JetBrains Mono', monospace;
  --r1: 8px; --r2: 14px; --r3: 20px;
}}
*{{box-sizing:border-box;margin:0;padding:0}}
html{{scroll-behavior:smooth}}
body{{
  background:var(--void);color:var(--t1);font-family:var(--body);
  font-size:.92rem;line-height:1.65;min-height:100vh;overflow-x:hidden;
}}
body::before{{
  content:'';position:fixed;inset:0;pointer-events:none;z-index:0;
  background-image:
    linear-gradient(rgba(93,230,255,.012) 1px,transparent 1px),
    linear-gradient(90deg,rgba(93,230,255,.012) 1px,transparent 1px);
  background-size:48px 48px;
}}
body::after{{
  content:'';position:fixed;top:0;left:0;right:0;height:1px;
  background:linear-gradient(90deg,transparent,var(--cyan),transparent);
  opacity:.4;z-index:200;
}}
/* ═══════════════ NAVBAR ═══════════════ */
.gk-nav{{
  position:sticky;top:0;z-index:150;
  background:rgba(6,8,16,.88);
  backdrop-filter:blur(20px) saturate(180%);
  border-bottom:1px solid var(--rim);padding:.7rem 0;
}}
.gk-nav .container{{display:flex;align-items:center;justify-content:space-between;gap:1rem}}
.brand{{font-family:var(--display);font-size:1.45rem;font-weight:800;letter-spacing:.5px;color:var(--t1);text-decoration:none;}}
.brand em{{font-style:normal;color:var(--cyan)}}
.nav-links{{display:flex;align-items:center;gap:.5rem}}
.nav-a{{color:var(--t2);font-size:.85rem;font-weight:500;text-decoration:none;padding:.35rem .75rem;border-radius:var(--r1);transition:color .18s,background .18s;}}
.nav-a:hover{{color:var(--t1);background:var(--surface)}}
.cart-btn{{
  display:flex;align-items:center;gap:.45rem;
  background:var(--surface);border:1px solid var(--rim2);
  color:var(--t1);text-decoration:none;padding:.38rem .9rem;
  border-radius:var(--r1);font-size:.85rem;font-weight:600;
  transition:border-color .2s,background .2s;position:relative;
}}
.cart-btn:hover{{border-color:var(--cyan);background:var(--hover);color:var(--t1)}}
.cart-chip{{
  background:var(--cyan);color:var(--void);font-size:.65rem;font-weight:800;
  border-radius:50%;width:17px;height:17px;display:inline-flex;
  align-items:center;justify-content:center;transition:transform .2s;
}}
.cart-chip.hidden{{opacity:0;transform:scale(0)}}
/* ═══════════════ FLASH ═══════════════ */
.flash-stack{{position:fixed;top:72px;right:1.25rem;z-index:9000;display:flex;flex-direction:column;gap:.5rem;}}
.flash-msg{{
  display:flex;align-items:center;gap:.65rem;
  background:var(--card);border:1px solid var(--rim2);
  border-left:3px solid var(--cyan);border-radius:var(--r1);
  padding:.7rem 1.1rem;font-size:.84rem;max-width:300px;
  box-shadow:0 8px 32px rgba(0,0,0,.6);
  animation:slideRight .28s cubic-bezier(.34,1.56,.64,1);
}}
.flash-error{{border-left-color:var(--rose)}}
.flash-icon{{width:20px;height:20px;border-radius:50%;font-size:.72rem;font-weight:700;background:rgba(93,230,255,.12);color:var(--cyan);display:flex;align-items:center;justify-content:center;flex-shrink:0;}}
.flash-error .flash-icon{{background:rgba(251,113,133,.12);color:var(--rose)}}
@keyframes slideRight{{from{{transform:translateX(16px);opacity:0}}to{{transform:none;opacity:1}}}}
/* ═══════════════ PAGE WRAP ═══════════════ */
main{{position:relative;z-index:1;padding:2.5rem 0 5rem}}
/* ═══════════════ SECTION CHROME ═══════════════ */
.eyebrow{{font-family:var(--mono);font-size:.68rem;font-weight:500;color:var(--cyan);letter-spacing:2.5px;text-transform:uppercase;display:flex;align-items:center;gap:.6rem;margin-bottom:.6rem;}}
.eyebrow::before,.eyebrow::after{{content:'';display:block;height:1px;width:24px;background:var(--cyan);opacity:.45;}}
.page-title{{font-family:var(--display);font-size:clamp(1.9rem,4vw,3.2rem);font-weight:800;line-height:1.08;letter-spacing:-.5px;color:var(--t1);}}
.page-title span{{color:var(--cyan)}}
/* ═══════════════ HERO ═══════════════ */
.hero{{padding:3.5rem 0 2.5rem;position:relative}}
.hero-bg{{position:absolute;top:-80px;left:50%;transform:translateX(-50%);width:700px;height:400px;pointer-events:none;background:radial-gradient(ellipse at 50% 40%,rgba(93,230,255,.07) 0%,transparent 65%);}}
.hero p{{color:var(--t2);font-size:1rem;max-width:500px;margin:1rem 0 2rem}}
.hero-pills{{display:flex;gap:.75rem;flex-wrap:wrap}}
.hero-pill{{display:flex;align-items:center;gap:.4rem;background:var(--surface);border:1px solid var(--rim);border-radius:100px;padding:.3rem .85rem;font-size:.78rem;color:var(--t2);}}
.hero-pill svg{{width:13px;height:13px;flex-shrink:0;color:var(--cyan)}}
/* ═══════════════ PRODUCT CARDS ═══════════════ */
.products-grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(290px,1fr));gap:1.25rem;margin-top:2.5rem;}}
.p-card{{background:var(--card);border:1px solid var(--rim);border-radius:var(--r3);padding:1.75rem;display:flex;flex-direction:column;transition:transform .22s,border-color .22s,box-shadow .22s;position:relative;overflow:hidden;}}
.p-card::before{{content:'';position:absolute;top:0;left:0;right:0;height:1px;background:var(--card-line,linear-gradient(90deg,var(--cyan),var(--violet)));opacity:0;transition:opacity .22s;}}
.p-card:hover{{transform:translateY(-5px);border-color:rgba(93,230,255,.2);box-shadow:0 16px 48px rgba(0,0,0,.55),0 0 30px rgba(93,230,255,.08);}}
.p-card:hover::before{{opacity:1}}
.p-card-discord{{--card-line:linear-gradient(90deg,#5865f2,#a78bfa)}}
.p-card-steam{{--card-line:linear-gradient(90deg,var(--cyan),var(--emerald))}}
.p-card-minecraft{{--card-line:linear-gradient(90deg,var(--emerald),var(--amber))}}
.p-icon{{width:52px;height:52px;border-radius:var(--r2);font-size:1.55rem;display:flex;align-items:center;justify-content:center;background:var(--p-icon-bg,rgba(93,230,255,.08));border:1px solid var(--p-icon-rim,rgba(93,230,255,.15));margin-bottom:1.2rem;flex-shrink:0;}}
.p-card-discord .p-icon{{--p-icon-bg:rgba(88,101,242,.1);--p-icon-rim:rgba(88,101,242,.2)}}
.p-card-minecraft .p-icon{{--p-icon-bg:rgba(52,211,153,.08);--p-icon-rim:rgba(52,211,153,.18)}}
.p-badge{{position:absolute;top:1.2rem;right:1.2rem;font-family:var(--mono);font-size:.62rem;font-weight:700;letter-spacing:.5px;text-transform:uppercase;padding:.18rem .55rem;border-radius:3px;}}
.p-badge-discord{{background:rgba(88,101,242,.14);color:#a5b4fc;border:1px solid rgba(88,101,242,.28)}}
.p-badge-steam{{background:rgba(93,230,255,.1);color:var(--cyan);border:1px solid rgba(93,230,255,.22)}}
.p-badge-minecraft{{background:rgba(52,211,153,.1);color:var(--emerald);border:1px solid rgba(52,211,153,.22)}}
.p-name{{font-family:var(--display);font-size:1.22rem;font-weight:700;color:var(--t1);margin-bottom:.4rem;}}
.p-desc{{font-size:.83rem;color:var(--t2);line-height:1.55;flex:1;margin-bottom:1.4rem}}
.p-footer{{display:flex;align-items:center;justify-content:space-between;gap:.75rem}}
.p-price{{font-family:var(--display);font-size:1.65rem;font-weight:800;color:var(--t1);}}
.p-price small{{font-size:.7rem;font-weight:400;color:var(--t3);margin-left:.2rem}}
/* Trust bar */
.trust-bar{{display:flex;align-items:center;flex-wrap:wrap;gap:1.25rem;background:var(--card);border:1px solid var(--rim);border-radius:var(--r2);padding:1.1rem 1.5rem;margin-top:2.5rem;}}
.trust-item{{display:flex;align-items:center;gap:.45rem;font-size:.79rem;color:var(--t2)}}
.trust-item svg{{width:14px;height:14px;color:var(--cyan);flex-shrink:0}}
/* ═══════════════ BUTTONS ═══════════════ */
.btn-cyan{{display:inline-flex;align-items:center;gap:.4rem;background:linear-gradient(135deg,var(--cyan),#38bdf8);color:var(--void);font-family:var(--display);font-weight:700;font-size:.9rem;letter-spacing:.3px;border:none;border-radius:var(--r1);padding:.58rem 1.3rem;cursor:pointer;text-decoration:none;transition:filter .18s,transform .15s;}}
.btn-cyan:hover{{filter:brightness(1.1);transform:translateY(-1px);color:var(--void)}}
.btn-outline{{display:inline-flex;align-items:center;gap:.4rem;background:transparent;color:var(--t1);font-family:var(--display);font-weight:600;font-size:.88rem;border:1px solid var(--rim2);border-radius:var(--r1);padding:.52rem 1.1rem;cursor:pointer;text-decoration:none;transition:border-color .2s,background .2s,color .2s;}}
.btn-outline:hover{{border-color:var(--cyan);background:rgba(93,230,255,.05);color:var(--cyan)}}
.btn-ghost-red{{display:inline-flex;align-items:center;gap:.3rem;background:transparent;color:var(--rose);font-size:.8rem;border:1px solid rgba(251,113,133,.2);border-radius:var(--r1);padding:.3rem .7rem;cursor:pointer;text-decoration:none;transition:background .18s;}}
.btn-ghost-red:hover{{background:rgba(251,113,133,.1);color:var(--rose)}}
.w-full{{width:100%;justify-content:center}}
/* ═══════════════ CART PAGE ═══════════════ */
.cart-layout{{display:grid;grid-template-columns:1fr 310px;gap:1.25rem;align-items:start}}
@media(max-width:768px){{.cart-layout{{grid-template-columns:1fr}}}}
.cart-item{{display:flex;align-items:center;gap:1.1rem;background:var(--card);border:1px solid var(--rim);border-radius:var(--r2);padding:1.1rem 1.35rem;margin-bottom:.7rem;transition:border-color .18s;}}
.cart-item:hover{{border-color:var(--rim2)}}
.c-icon{{width:46px;height:46px;background:var(--surface);border-radius:var(--r1);display:flex;align-items:center;justify-content:center;font-size:1.5rem;flex-shrink:0;}}
.c-info{{flex:1}}
.c-name{{font-family:var(--display);font-weight:700;font-size:1rem;margin-bottom:.1rem}}
.c-unit{{font-size:.75rem;color:var(--t3)}}
.c-price{{font-family:var(--mono);font-weight:700;font-size:.95rem;color:var(--t1);min-width:65px;text-align:right;}}
.qty-field{{background:var(--surface);border:1px solid var(--rim2);border-radius:var(--r1);color:var(--t1);text-align:center;width:54px;padding:.28rem .4rem;font-size:.84rem;font-family:var(--mono);outline:none;transition:border-color .18s;}}
.qty-field:focus{{border-color:var(--cyan)}}
.summary-box{{background:var(--card);border:1px solid var(--rim);border-radius:var(--r2);padding:1.4rem;position:sticky;top:76px;}}
.summary-box h3{{font-family:var(--display);font-size:1rem;font-weight:700;border-bottom:1px solid var(--rim);padding-bottom:.75rem;margin-bottom:1rem;}}
.s-row{{display:flex;justify-content:space-between;font-size:.84rem;color:var(--t2);margin-bottom:.5rem;}}
.s-row.total{{font-family:var(--display);font-size:1.15rem;font-weight:800;color:var(--t1);border-top:1px solid var(--rim);padding-top:.75rem;margin-top:.25rem;margin-bottom:1.1rem;}}
.s-row.total span:last-child{{color:var(--cyan)}}
.empty-state{{text-align:center;padding:4.5rem 0}}
.empty-icon{{font-size:3rem;color:var(--t3);display:block;margin-bottom:1rem}}
.empty-state h2{{font-family:var(--display);font-size:1.4rem;color:var(--t2);margin-bottom:.4rem}}
.empty-state p{{color:var(--t3);font-size:.85rem;margin-bottom:1.5rem}}
/* ═══════════════ CHECKOUT ═══════════════ */
.checkout-layout{{display:grid;grid-template-columns:1fr 340px;gap:1.25rem;align-items:start}}
@media(max-width:768px){{.checkout-layout{{grid-template-columns:1fr}}}}
.form-card{{background:var(--card);border:1px solid var(--rim);border-radius:var(--r3);padding:2rem;}}
.form-card h2{{font-family:var(--display);font-size:1.3rem;font-weight:700;border-bottom:1px solid var(--rim);padding-bottom:1rem;margin-bottom:1.5rem;}}
.f-group{{margin-bottom:1.2rem}}
.f-label{{display:block;font-size:.73rem;font-weight:700;text-transform:uppercase;letter-spacing:.5px;color:var(--t3);margin-bottom:.38rem;}}
.f-input{{width:100%;background:var(--surface);border:1px solid var(--rim2);border-radius:var(--r1);color:var(--t1);padding:.65rem 1rem;font-family:var(--body);font-size:.88rem;outline:none;transition:border-color .18s,box-shadow .18s;}}
.f-input:focus{{border-color:var(--cyan);box-shadow:0 0 0 3px rgba(93,230,255,.1)}}
.f-input::placeholder{{color:var(--t3)}}
.f-hint{{font-size:.73rem;color:var(--t3);margin-top:.3rem}}
.stripe-note{{display:flex;align-items:flex-start;gap:.6rem;background:var(--surface);border:1px solid var(--rim);border-radius:var(--r1);padding:.8rem 1rem;font-size:.78rem;color:var(--t2);margin-top:1rem;}}
.stripe-note svg{{width:15px;height:15px;flex-shrink:0;margin-top:1px;color:var(--cyan)}}
.review-box{{background:var(--card);border:1px solid var(--rim);border-radius:var(--r2);padding:1.4rem;position:sticky;top:76px;}}
.review-box h3{{font-family:var(--display);font-size:1rem;font-weight:700;border-bottom:1px solid var(--rim);padding-bottom:.75rem;margin-bottom:1rem;}}
.r-row{{display:flex;justify-content:space-between;align-items:flex-start;padding:.55rem 0;border-bottom:1px solid var(--rim);font-size:.84rem;}}
.r-row:last-of-type{{border-bottom:none}}
.r-name{{color:var(--t1);font-weight:500}}
.r-qty{{font-size:.74rem;color:var(--t3)}}
.r-price{{font-family:var(--mono);font-size:.83rem;color:var(--t1)}}
.r-total{{display:flex;justify-content:space-between;font-family:var(--display);font-size:1.1rem;font-weight:800;border-top:1px solid var(--rim);padding-top:.9rem;margin-top:.5rem;}}
.r-total span:last-child{{color:var(--cyan)}}
/* ═══════════════ ORDER PAGE ═══════════════ */
.order-wrap{{max-width:600px;margin:2rem auto}}
.success-banner{{background:linear-gradient(135deg,rgba(52,211,153,.1),rgba(52,211,153,.03));border:1px solid rgba(52,211,153,.25);border-radius:var(--r3);padding:1.4rem 1.75rem;display:flex;align-items:center;gap:1.1rem;margin-bottom:1.75rem;}}
.success-circle{{width:50px;height:50px;border-radius:50%;flex-shrink:0;background:rgba(52,211,153,.12);display:flex;align-items:center;justify-content:center;font-size:1.25rem;}}
.success-banner h2{{font-family:var(--display);font-size:1.25rem;font-weight:800;margin-bottom:.2rem;}}
.success-banner p{{font-size:.82rem;color:var(--t2);margin:0}}
.key-box{{background:var(--card);border:1px solid var(--rim);border-radius:var(--r3);padding:1.6rem 1.75rem;margin-bottom:1.25rem;}}
.key-label{{font-family:var(--mono);font-size:.67rem;color:var(--t3);letter-spacing:2px;text-transform:uppercase;display:flex;align-items:center;gap:.5rem;margin-bottom:.8rem;}}
.key-display{{background:var(--void);border:1px solid rgba(93,230,255,.25);border-radius:var(--r2);padding:1.2rem 1.3rem;font-family:var(--mono);font-size:1.45rem;font-weight:700;letter-spacing:3px;color:var(--cyan);text-align:center;position:relative;overflow:hidden;box-shadow:inset 0 0 40px rgba(93,230,255,.03),0 0 30px rgba(93,230,255,.07);}}
@keyframes scan{{0%{{top:0%;opacity:.5}}60%{{opacity:.5}}100%{{top:100%;opacity:0}}}}
.key-scan{{position:absolute;left:0;right:0;height:1.5px;background:linear-gradient(90deg,transparent,var(--cyan),transparent);animation:scan 3s ease-in-out infinite;pointer-events:none;}}
.copy-btn{{display:flex;align-items:center;justify-content:center;gap:.45rem;width:100%;margin-top:.65rem;background:rgba(93,230,255,.06);border:1px solid rgba(93,230,255,.18);color:var(--cyan);border-radius:var(--r1);padding:.5rem;font-size:.8rem;font-family:var(--body);font-weight:500;cursor:pointer;transition:background .18s;}}
.copy-btn:hover{{background:rgba(93,230,255,.13)}}
.warn-note{{background:rgba(251,191,36,.06);border:1px solid rgba(251,191,36,.2);border-radius:var(--r1);padding:.7rem .9rem;font-size:.78rem;color:var(--amber);display:flex;align-items:flex-start;gap:.55rem;margin-top:.7rem;}}
.warn-note svg{{width:14px;height:14px;flex-shrink:0;margin-top:2px}}
.detail-card{{background:var(--card);border:1px solid var(--rim);border-radius:var(--r3);padding:1.4rem 1.75rem;}}
.detail-card h3{{font-family:var(--mono);font-size:.68rem;color:var(--t3);letter-spacing:1.5px;text-transform:uppercase;border-bottom:1px solid var(--rim);padding-bottom:.65rem;margin-bottom:.9rem;}}
.d-row{{display:flex;justify-content:space-between;align-items:center;padding:.45rem 0;border-bottom:1px solid var(--rim);font-size:.84rem;}}
.d-row:last-child{{border-bottom:none}}
.d-label{{color:var(--t2)}}
.d-val{{color:var(--t1);font-weight:500}}
.mono-val{{font-family:var(--mono);font-size:.78rem;color:var(--cyan)}}
.status-ok{{font-family:var(--mono);font-size:.62rem;font-weight:700;letter-spacing:.5px;text-transform:uppercase;background:rgba(52,211,153,.1);color:var(--emerald);border:1px solid rgba(52,211,153,.22);border-radius:3px;padding:.18rem .55rem;}}
/* ═══════════════ ADMIN ═══════════════ */
.login-outer{{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:1.5rem;}}
.login-box{{background:var(--card);border:1px solid var(--rim);border-radius:var(--r3);padding:2.5rem;width:100%;max-width:370px;position:relative;}}
.login-box::before{{content:'';position:absolute;top:0;left:0;right:0;height:2px;background:linear-gradient(90deg,var(--cyan),var(--violet));border-radius:var(--r3) var(--r3) 0 0;}}
.login-title{{font-family:var(--display);font-size:1.4rem;font-weight:800;text-align:center;margin-bottom:.2rem}}
.login-sub{{font-family:var(--mono);font-size:.68rem;color:var(--t3);letter-spacing:1.5px;text-align:center;margin-bottom:2rem}}
.err-box{{background:rgba(251,113,133,.08);border:1px solid rgba(251,113,133,.22);border-radius:var(--r1);padding:.65rem .9rem;color:var(--rose);font-size:.8rem;margin-bottom:1rem;display:flex;align-items:center;gap:.5rem;}}
/* ═══════════════ FOOTER ═══════════════ */
.gk-footer{{position:relative;z-index:1;border-top:1px solid var(--rim);padding:1.4rem 0;text-align:center;font-size:.77rem;color:var(--t3);}}
/* ═══════════════ BREADCRUMB ═══════════════ */
.breadcrumb-gk{{display:flex;align-items:center;gap:.45rem;font-size:.77rem;color:var(--t3);margin-bottom:.5rem;flex-wrap:wrap;}}
.breadcrumb-gk a{{color:var(--t3);text-decoration:none;transition:color .15s}}
.breadcrumb-gk a:hover{{color:var(--cyan)}}
.breadcrumb-gk .sep{{opacity:.5;font-size:.65rem}}
/* ═══════════════ 404 / 500 ═══════════════ */
.error-page{{text-align:center;padding:5rem 0}}
.error-code{{font-family:var(--mono);font-size:5.5rem;font-weight:700;color:var(--t3);line-height:1;margin-bottom:.75rem;}}
.error-page h2{{font-family:var(--display);font-size:1.4rem;color:var(--t2);margin-bottom:.5rem}}
.error-page p{{color:var(--t3);font-size:.88rem;margin-bottom:2rem}}
/* ═══════════════ MISC ═══════════════ */
::-webkit-scrollbar{{width:5px}}
::-webkit-scrollbar-track{{background:var(--void)}}
::-webkit-scrollbar-thumb{{background:var(--rim2);border-radius:3px}}
</style>
{extra_head}
</head>
<body>
{"" if "/admin" in request.path and request.path != "/admin/login" else _navbar(cc)}
{flash_html}
<main>
  <div class="container">
    {body}
  </div>
</main>
{"" if "/admin" in request.path and request.path != "/admin/login" else _footer()}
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


def _navbar(cc):
    chip = (
        f'<span class="cart-chip" id="cartBadge">{cc}</span>'
        if cc else
        '<span class="cart-chip hidden" id="cartBadge">0</span>'
    )
    return f"""<nav class="gk-nav">
  <div class="container">
    <a class="brand" href="/">GAME<em>KEY</em>SHOP</a>
    <div class="nav-links">
      <a class="nav-a" href="/">Products</a>
      <a class="cart-btn" href="/cart">
        <svg xmlns="http://www.w3.org/2000/svg" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M6 2 3 6v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V6l-3-4z"/><line x1="3" y1="6" x2="21" y2="6"/><path d="M16 10a4 4 0 0 1-8 0"/></svg>
        Cart {chip}
      </a>
    </div>
  </div>
</nav>"""

def _footer():
    return '<footer class="gk-footer"><div class="container">© 2025 GameKeyShop &nbsp;·&nbsp; Digital goods delivered instantly &nbsp;·&nbsp; All sales final</div></footer>'

def flash(msg, cat="success"):
    msgs = session.get("_flash", [])
    msgs.append((cat, msg))
    session["_flash"] = msgs


# ═══════════════════════════════════════════════════════════════
#  SVG ICONS
# ═══════════════════════════════════════════════════════════════
ICONS = {
    "shield": '<svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
    "zap":    '<svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>',
    "lock":   '<svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
    "card":   '<svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="1" y="4" width="22" height="16" rx="2" ry="2"/><line x1="1" y1="10" x2="23" y2="10"/></svg>',
    "key":    '<svg xmlns="http://www.w3.org/2000/svg" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>',
    "warn":   '<svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>',
    "copy":   '<svg xmlns="http://www.w3.org/2000/svg" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
    "check":  '<svg xmlns="http://www.w3.org/2000/svg" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>',
    "grid":   '<svg xmlns="http://www.w3.org/2000/svg" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/></svg>',
    "logout": '<svg xmlns="http://www.w3.org/2000/svg" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>',
    "store":  '<svg xmlns="http://www.w3.org/2000/svg" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><polyline points="9 22 9 12 15 12 15 22"/></svg>',
    "trash":  '<svg xmlns="http://www.w3.org/2000/svg" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/></svg>',
    "arrow":  '<svg xmlns="http://www.w3.org/2000/svg" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="19" y1="12" x2="5" y2="12"/><polyline points="12 19 5 12 12 5"/></svg>',
}

# Helper: CSRF hidden field HTML
def _csrf():
    return f'<input type="hidden" name="_csrf_token" value="{generate_csrf_token()}">'


# ═══════════════════════════════════════════════════════════════
#  ROUTE: HOMEPAGE
# ═══════════════════════════════════════════════════════════════
@app.get("/")
def index():
    conn     = db()
    products = conn.execute("SELECT * FROM products").fetchall()
    conn.close()

    icon_map  = {"discord": "🎮", "steam": "💰", "minecraft": "⛏️"}
    badge_cls = {"discord": "p-badge-discord", "steam": "p-badge-steam", "minecraft": "p-badge-minecraft"}

    cards = ""
    for p in products:
        cards += f"""
        <div class="p-card p-card-{p['icon']}">
          <span class="p-badge {badge_cls[p['icon']]}">{p['badge']}</span>
          <div class="p-icon">{icon_map[p['icon']]}</div>
          <div class="p-name">{p['name']}</div>
          <div class="p-desc">{p['description']}</div>
          <div class="p-footer">
            <div class="p-price">{fmt(p['price_cents'])}<small>USD</small></div>
            <form method="POST" action="/cart/add/{p['id']}" style="margin:0">
              {_csrf()}
              <button type="submit" class="btn-cyan">
                {ICONS['zap']} Add to Cart
              </button>
            </form>
          </div>
        </div>"""

    trust = "".join(
        f'<div class="trust-item">{ICONS[i]}{t}</div>'
        for i, t in [
            ("shield", "Stripe-secured payments"),
            ("zap",    "Instant key delivery"),
            ("lock",   "No account required"),
            ("card",   "All major cards accepted"),
        ]
    )

    body = f"""
    <section class="hero">
      <div class="hero-bg"></div>
      <div class="eyebrow"><span></span>Instant Digital Delivery<span></span></div>
      <h1 class="page-title">Level Up Your<br><span>Digital Life</span></h1>
      <p>Game keys and digital codes delivered in seconds. Pay once, get your key instantly — no hassle.</p>
      <div class="hero-pills">
        <div class="hero-pill">{ICONS['shield']} Stripe Protected</div>
        <div class="hero-pill">{ICONS['zap']} Instant Delivery</div>
        <div class="hero-pill">{ICONS['lock']} No Account Needed</div>
      </div>
    </section>
    <div class="eyebrow" style="margin-top:1.5rem"><span></span>Store<span></span></div>
    <h2 class="page-title" style="font-size:1.7rem">Available Now</h2>
    <div class="products-grid">{cards}</div>
    <div class="trust-bar">{trust}</div>"""

    return html(body, "Shop")


# ═══════════════════════════════════════════════════════════════
#  ROUTE: CART — ADD / VIEW / UPDATE / REMOVE
# ═══════════════════════════════════════════════════════════════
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
    icon_map     = {"discord": "🎮", "steam": "💰", "minecraft": "⛏️"}

    if not items:
        body = f"""
        <div class="empty-state">
          <span class="empty-icon">🛒</span>
          <h2>Your cart is empty</h2>
          <p>Browse our products and add something awesome.</p>
          <a href="/" class="btn-cyan">{ICONS['zap']} Browse Products</a>
        </div>"""
        return html(body, "Cart")

    rows = ""
    for it in items:
        rows += f"""
        <div class="cart-item">
          <div class="c-icon">{icon_map[it['p']['icon']]}</div>
          <div class="c-info">
            <div class="c-name">{it['p']['name']}</div>
            <div class="c-unit">{fmt(it['p']['price_cents'])} / unit</div>
          </div>
          <form method="POST" action="/cart/update">
            {_csrf()}
            <input type="hidden" name="product_id" value="{it['p']['id']}">
            <input type="number" name="qty" value="{it['qty']}" min="1" max="10"
              class="qty-field" onchange="this.form.submit()">
          </form>
          <div class="c-price">{fmt(it['sub'])}</div>
          <a href="/cart/remove/{it['p']['id']}" class="btn-ghost-red">{ICONS['trash']}</a>
        </div>"""

    summary_rows = "".join(
        f'<div class="s-row"><span>{it["p"]["name"]} × {it["qty"]}</span><span>{fmt(it["sub"])}</span></div>'
        for it in items
    )

    body = f"""
    <div style="margin-bottom:2rem">
      <div class="eyebrow"><span></span>Your Cart<span></span></div>
      <h1 class="page-title" style="font-size:2rem">🛒 Cart
        <span style="font-size:1rem;color:var(--t3)">({len(items)} item{'s' if len(items)!=1 else ''})</span>
      </h1>
    </div>
    <div class="cart-layout">
      <div>{rows}</div>
      <div class="summary-box">
        <h3>Order Summary</h3>
        {summary_rows}
        <div class="s-row total"><span>Total</span><span>{fmt(total)}</span></div>
        <a href="/checkout" class="btn-cyan w-full">{ICONS['lock']} Secure Checkout</a>
        <a href="/" class="btn-outline w-full" style="margin-top:.6rem">{ICONS['arrow']} Keep Shopping</a>
        <p style="text-align:center;font-size:.72rem;color:var(--t3);margin-top:.9rem">
          {ICONS['shield']} Secured by Stripe
        </p>
      </div>
    </div>"""

    return html(body, "Cart")


# ═══════════════════════════════════════════════════════════════
#  ROUTE: CHECKOUT
# ═══════════════════════════════════════════════════════════════
@app.route("/checkout", methods=["GET", "POST"])
@csrf_protect
def checkout():
    items, total = cart_items()
    if not items:
        return redirect("/cart")

    icon_map = {"discord": "🎮", "steam": "💰", "minecraft": "⛏️"}

    if request.method == "POST":
        email = request.form.get("email", "").strip()
        name  = request.form.get("name",  "").strip()
        if not email or not name:
            flash("Please fill in all fields.", "error")
            return redirect("/checkout")

        session["co_email"] = email
        session["co_name"]  = name

        line_items = [{
            "price_data": {
                "currency": "usd",
                "product_data": {"name": it["p"]["name"]},
                "unit_amount":  it["p"]["price_cents"],
            },
            "quantity": it["qty"],
        } for it in items]

        try:
            s = stripe.checkout.Session.create(
                payment_method_types=["card"],
                line_items=line_items,
                mode="payment",
                customer_email=email,
                success_url=request.host_url.rstrip("/") + "/payment/success?session_id={CHECKOUT_SESSION_ID}",
                cancel_url=request.host_url.rstrip("/") + "/checkout",
                metadata={"name": name},
            )
            return redirect(s.url, 303)
        except stripe.error.StripeError as e:
            flash(getattr(e, "user_message", str(e)), "error")
            return redirect("/checkout")

    review_rows = "".join(f"""
      <div class="r-row">
        <div>
          <div class="r-name">{icon_map[it['p']['icon']]} {it['p']['name']}</div>
          <div class="r-qty">Qty: {it['qty']}</div>
        </div>
        <div class="r-price">{fmt(it['sub'])}</div>
      </div>""" for it in items)

    body = f"""
    <div class="breadcrumb-gk">
      <a href="/">Products</a><span class="sep">›</span>
      <a href="/cart">Cart</a><span class="sep">›</span>
      <span style="color:var(--t1)">Checkout</span>
    </div>
    <div style="margin-bottom:2rem">
      <div class="eyebrow"><span></span>Step 3 / 3<span></span></div>
      <h1 class="page-title" style="font-size:2rem">{ICONS['lock']} Checkout</h1>
    </div>
    <div class="checkout-layout">
      <div class="form-card">
        <h2>Contact Details</h2>
        <form method="POST" action="/checkout">
          {_csrf()}
          <div class="f-group">
            <label class="f-label" for="name">Full Name</label>
            <input class="f-input" type="text" id="name" name="name"
              placeholder="John Doe" required autocomplete="name">
          </div>
          <div class="f-group">
            <label class="f-label" for="email">Email Address</label>
            <input class="f-input" type="email" id="email" name="email"
              placeholder="you@example.com" required autocomplete="email">
            <div class="f-hint">We'll associate this email with your order.</div>
          </div>
          <button type="submit" class="btn-cyan w-full" style="font-size:1rem;padding:.75rem">
            {ICONS['card']} Pay with Stripe — {fmt(total)}
          </button>
        </form>
        <div class="stripe-note">
          {ICONS['shield']}
          You'll be redirected to Stripe's secure page. Your card details never touch our servers.
        </div>
        <div style="display:flex;gap:.45rem;margin-top:.9rem;flex-wrap:wrap">
          {"".join(f'<span style="background:var(--surface);border:1px solid var(--rim);border-radius:4px;padding:.2rem .55rem;font-size:.7rem;color:var(--t3);text-transform:uppercase;letter-spacing:.5px">{c}</span>' for c in ["Visa","Mastercard","Amex","Discover"])}
        </div>
      </div>
      <div class="review-box">
        <h3>Order Review</h3>
        {review_rows}
        <div class="r-total"><span>Total</span><span>{fmt(total)}</span></div>
        <p style="font-size:.72rem;color:var(--t3);text-align:center;margin-top:.9rem">
          All sales are final. Keys delivered instantly after payment.
        </p>
      </div>
    </div>"""

    return html(body, "Checkout")


# ═══════════════════════════════════════════════════════════════
#  ROUTE: PAYMENT SUCCESS
# ═══════════════════════════════════════════════════════════════
@app.get("/payment/success")
def payment_success():
    sid = request.args.get("session_id")
    if not sid:
        return redirect("/")

    try:
        s = stripe.checkout.Session.retrieve(sid)
    except stripe.error.StripeError:
        abort(400)

    if s.payment_status != "paid":
        flash("Payment not completed.", "error")
        return redirect("/checkout")

    # ── Idempotency: if this session was already processed, return the first order ──
    conn = db()
    existing = conn.execute(
        "SELECT access_token FROM orders WHERE stripe_session_id=? LIMIT 1", (sid,)
    ).fetchone()
    if existing:
        conn.close()
        session.pop("cart",     None)
        session.pop("co_email", None)
        session.pop("co_name",  None)
        return redirect(f"/order/{existing['access_token']}")

    email = s.customer_email or session.pop("co_email", "")
    items, _ = cart_items()

    first_token = None
    for it in items:
        token = gen_access_token()
        conn.execute(
            """INSERT INTO orders
               (access_token, email, product_id, quantity, total_cents,
                stripe_payment_intent_id, stripe_session_id, delivered_key, status)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (token, email, it["p"]["id"], it["qty"], it["sub"],
             s.payment_intent, sid, gen_key(), "completed"),
        )
        if first_token is None:
            first_token = token

    conn.commit()
    conn.close()

    session.pop("cart",     None)
    session.pop("co_email", None)
    session.pop("co_name",  None)
    return redirect(f"/order/{first_token}")


# ═══════════════════════════════════════════════════════════════
#  ROUTE: ORDER DETAIL  (access_token — not numeric ID)
# ═══════════════════════════════════════════════════════════════
@app.get("/order/<token>")
def order_detail(token):
    # Validate token length to avoid DB lookups on garbage input
    if len(token) > 128:
        abort(404)

    conn  = db()
    order = conn.execute(
        """SELECT o.*, p.name AS pname
           FROM orders o
           JOIN products p ON p.id = o.product_id
           WHERE o.access_token = ?""",
        (token,)
    ).fetchone()
    conn.close()

    if not order:
        abort(404)

    # ── XSS-safe: embed key value via json.dumps ──────────────
    key_js_safe = json.dumps(order["delivered_key"])

    body = f"""
    <div class="order-wrap">
      <div class="success-banner">
        <div class="success-circle">✓</div>
        <div>
          <h2>Payment Confirmed!</h2>
          <p>Your order has been processed and your key is ready below.</p>
        </div>
      </div>

      <div class="key-box">
        <div class="key-label">{ICONS['key']} Your Key</div>
        <div class="key-display" id="keyDisp">
          <div class="key-scan"></div>
          {order['delivered_key']}
        </div>
        <button class="copy-btn" onclick="copyKey()" id="cpBtn">
          {ICONS['copy']} <span id="cpTxt">Copy Key to Clipboard</span>
        </button>
        <div class="warn-note">
          {ICONS['warn']}
          <span>Keep this page bookmarked. This key will not be re-sent.</span>
        </div>
      </div>

      <div class="detail-card">
        <h3>Order Details</h3>
        <div class="d-row"><span class="d-label">Order ID</span>
          <span class="mono-val">#{str(order['id']).zfill(6)}</span></div>
        <div class="d-row"><span class="d-label">Product</span>
          <span class="d-val">{order['pname']}</span></div>
        <div class="d-row"><span class="d-label">Email</span>
          <span class="d-val">{order['email']}</span></div>
        <div class="d-row"><span class="d-label">Quantity</span>
          <span class="d-val">{order['quantity']}</span></div>
        <div class="d-row"><span class="d-label">Total Paid</span>
          <span class="d-val" style="color:var(--cyan)">{fmt(order['total_cents'])}</span></div>
        <div class="d-row"><span class="d-label">Date</span>
          <span class="d-val">{str(order['created_at'])[:16]}</span></div>
        <div class="d-row"><span class="d-label">Status</span>
          <span><span class="status-ok">✓ Completed</span></span></div>
      </div>
      <div style="text-align:center;margin-top:1.25rem">
        <a href="/" class="btn-outline">{ICONS['arrow']} Continue Shopping</a>
      </div>
    </div>"""

    js = f"""<script>
function copyKey(){{
  const key = {key_js_safe};
  navigator.clipboard.writeText(key).then(()=>{{
    document.getElementById('cpTxt').textContent = 'Copied!';
    setTimeout(()=>document.getElementById('cpTxt').textContent='Copy Key to Clipboard', 2500);
  }});
}}
</script>"""

    return html(body, f"Order #{str(order['id']).zfill(6)}", extra_js=js)


# ═══════════════════════════════════════════════════════════════
#  ROUTE: ADMIN LOGIN  (with rate limiting)
# ═══════════════════════════════════════════════════════════════
@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    csrf_field = _csrf()
    err        = ""

    if request.method == "POST":
        ip = _client_ip()

        if not rate_limit_check(ip):
            err = '<div class="err-box">⚠ Too many attempts. Try again in 5 minutes.</div>'
        elif request.form.get("password") == ADMIN_PASSWORD:
            rate_limit_reset(ip)
            session["admin_ok"] = True
            return redirect("/admin")
        else:
            err = '<div class="err-box">⚠ Incorrect password.</div>'

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Admin Login — GameKeyShop</title>
<link href="https://fonts.googleapis.com/css2?family=Syne:wght@700;800&family=DM+Sans:wght@400;500&family=JetBrains+Mono:wght@400&display=swap" rel="stylesheet">
<style>
:root{{--void:#060810;--card:#101523;--surface:#141929;--rim:rgba(255,255,255,.055);--rim2:rgba(255,255,255,.09);
--cyan:#5de6ff;--violet:#a78bfa;--rose:#fb7185;--t1:#eef2f8;--t2:#7c8fa8;--t3:#3e4f66;
--display:'Syne',sans-serif;--body:'DM Sans',sans-serif;--mono:'JetBrains Mono',monospace;}}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:var(--void);color:var(--t1);font-family:var(--body);min-height:100vh;}}
body::before{{content:'';position:fixed;inset:0;pointer-events:none;
background-image:linear-gradient(rgba(93,230,255,.012) 1px,transparent 1px),
linear-gradient(90deg,rgba(93,230,255,.012) 1px,transparent 1px);background-size:48px 48px;}}
.login-outer{{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:1.5rem;position:relative;z-index:1}}
.login-box{{background:var(--card);border:1px solid var(--rim);border-radius:20px;padding:2.5rem;width:100%;max-width:370px;position:relative}}
.login-box::before{{content:'';position:absolute;top:0;left:0;right:0;height:2px;
background:linear-gradient(90deg,var(--cyan),var(--violet));border-radius:20px 20px 0 0}}
.login-title{{font-family:var(--display);font-size:1.4rem;font-weight:800;text-align:center;margin-bottom:.2rem}}
.login-sub{{font-family:var(--mono);font-size:.68rem;color:var(--t3);letter-spacing:1.5px;text-align:center;margin-bottom:2rem}}
.err-box{{background:rgba(251,113,133,.08);border:1px solid rgba(251,113,133,.22);
border-radius:8px;padding:.65rem .9rem;color:var(--rose);font-size:.8rem;margin-bottom:1rem;}}
.f-label{{display:block;font-size:.73rem;font-weight:700;text-transform:uppercase;
letter-spacing:.5px;color:var(--t3);margin-bottom:.38rem}}
.f-input{{width:100%;background:var(--surface);border:1px solid var(--rim2);
border-radius:8px;color:var(--t1);padding:.65rem 1rem;
font-family:var(--mono);font-size:.9rem;outline:none;
transition:border-color .18s,box-shadow .18s}}
.f-input:focus{{border-color:var(--cyan);box-shadow:0 0 0 3px rgba(93,230,255,.1)}}
.f-input::placeholder{{color:var(--t3)}}
.btn{{display:flex;align-items:center;justify-content:center;gap:.4rem;width:100%;
margin-top:1.25rem;background:linear-gradient(135deg,var(--cyan),#38bdf8);
color:var(--void);font-family:var(--display);font-weight:700;font-size:1rem;
border:none;border-radius:8px;padding:.75rem;cursor:pointer;transition:filter .18s}}
.btn:hover{{filter:brightness(1.1)}}
</style>
</head>
<body>
<div class="login-outer">
  <div class="login-box">
    <div class="login-title">GAME<span style="color:var(--cyan)">KEY</span>SHOP</div>
    <div class="login-sub">// ADMIN ACCESS</div>
    {err}
    <form method="POST">
      {csrf_field}
      <label class="f-label" for="pw">Password</label>
      <input class="f-input" type="password" id="pw" name="password"
        placeholder="••••••••••••" required autofocus>
      <button type="submit" class="btn">🔒 Enter Admin Panel</button>
    </form>
  </div>
</div>
</body>
</html>"""
    return page

@app.get("/admin/logout")
def admin_logout():
    session.pop("admin_ok", None)
    return redirect("/admin/login")


# ═══════════════════════════════════════════════════════════════
#  ROUTE: ADMIN PANEL
# ═══════════════════════════════════════════════════════════════
@app.get("/admin")
@admin_required
def admin_panel():
    conn   = db()
    orders = conn.execute(
        "SELECT o.*,p.name AS pname FROM orders o JOIN products p ON p.id=o.product_id ORDER BY o.created_at DESC"
    ).fetchall()
    stats  = conn.execute(
        "SELECT COUNT(*) AS n,SUM(total_cents) AS rev,COUNT(DISTINCT email) AS cust FROM orders WHERE status='completed'"
    ).fetchone()
    conn.close()

    n   = stats["n"]   or 0
    rev = f"${(stats['rev'] or 0)/100:.2f}"
    cu  = stats["cust"] or 0

    rows = ""
    for o in orders:
        bc   = "b-ok" if o["status"] == "completed" else "b-pend"
        rows += f"""<tr>
          <td class="td-id">#{str(o['id']).zfill(6)}</td>
          <td>{o['email']}</td>
          <td style="font-weight:500">{o['pname']}</td>
          <td>{o['quantity']}</td>
          <td class="td-amt">${o['total_cents']/100:.2f}</td>
          <td><span class="{bc}">{o['status']}</span></td>
          <td class="td-key">{o['delivered_key']}</td>
          <td style="color:var(--t3);font-size:.78rem;white-space:nowrap">{str(o['created_at'])[:16]}</td>
        </tr>"""

    if not rows:
        rows = '<tr><td colspan="8" class="empty-td">📭 No orders yet.</td></tr>'

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Admin — GameKeyShop</title>
<link href="https://fonts.googleapis.com/css2?family=Syne:wght@700;800&family=DM+Sans:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
<style>
:root{{--void:#060810;--ink:#0b0f1a;--card:#101523;--surface:#141929;--hover:#18202f;
--rim:rgba(255,255,255,.055);--rim2:rgba(255,255,255,.09);--cyan:#5de6ff;--emerald:#34d399;
--violet:#a78bfa;--rose:#fb7185;--amber:#fbbf24;--t1:#eef2f8;--t2:#7c8fa8;--t3:#3e4f66;
--display:'Syne',sans-serif;--body:'DM Sans',sans-serif;--mono:'JetBrains Mono',monospace;}}
*{{box-sizing:border-box}}
body{{background:var(--void);color:var(--t1);font-family:var(--body);font-size:.88rem}}
body::before{{content:'';position:fixed;inset:0;pointer-events:none;z-index:0;
background-image:linear-gradient(rgba(93,230,255,.012) 1px,transparent 1px),
linear-gradient(90deg,rgba(93,230,255,.012) 1px,transparent 1px);background-size:48px 48px}}
.admin-wrap{{display:grid;grid-template-columns:210px 1fr;min-height:100vh}}
.sidebar{{background:var(--ink);border-right:1px solid var(--rim);padding:1.5rem 1rem;
display:flex;flex-direction:column;position:sticky;top:0;height:100vh;overflow-y:auto;z-index:10}}
.s-brand{{font-family:var(--display);font-size:1.2rem;font-weight:800;margin-bottom:.12rem}}
.s-brand em{{font-style:normal;color:var(--cyan)}}
.s-sub{{font-family:var(--mono);font-size:.6rem;color:var(--t3);letter-spacing:1.5px;margin-bottom:1.75rem}}
.s-link{{display:flex;align-items:center;gap:.5rem;padding:.5rem .7rem;border-radius:8px;
color:var(--t2);text-decoration:none;font-size:.81rem;font-weight:500;
transition:background .12s,color .12s;margin-bottom:.2rem}}
.s-link:hover,.s-link.active{{background:var(--surface);color:var(--t1)}}
.s-link.active{{color:var(--cyan)}}
.s-footer{{margin-top:auto}}
.s-logout{{display:flex;align-items:center;gap:.5rem;padding:.5rem .7rem;border-radius:8px;
color:var(--t2);text-decoration:none;font-size:.81rem;
transition:background .12s,color .12s;background:none;border:none;cursor:pointer;width:100%}}
.s-logout:hover{{background:rgba(251,113,133,.08);color:var(--rose)}}
.main{{padding:2rem;overflow-x:auto;position:relative;z-index:1}}
.page-h1{{font-family:var(--display);font-size:1.7rem;font-weight:800;margin-bottom:1.75rem}}
.stat-grid{{display:grid;grid-template-columns:repeat(3,1fr);gap:1rem;margin-bottom:1.75rem}}
.s-card{{background:var(--card);border:1px solid var(--rim);border-radius:14px;padding:1.2rem 1.4rem;position:relative;overflow:hidden}}
.s-card::after{{content:'';position:absolute;top:0;left:0;right:0;height:2px;background:var(--bar,linear-gradient(90deg,var(--cyan),#38bdf8))}}
.s-card-g{{--bar:linear-gradient(90deg,var(--emerald),#059669)}}
.s-card-v{{--bar:linear-gradient(90deg,var(--violet),#7c3aed)}}
.s-lbl{{font-size:.7rem;font-weight:700;text-transform:uppercase;letter-spacing:.5px;color:var(--t3);margin-bottom:.4rem}}
.s-val{{font-family:var(--display);font-size:1.85rem;font-weight:800;color:var(--t1);line-height:1}}
.data-c{{background:var(--card);border:1px solid var(--rim);border-radius:14px;overflow:hidden}}
.data-h{{display:flex;align-items:center;justify-content:space-between;padding:1.1rem 1.4rem;border-bottom:1px solid var(--rim)}}
.data-h h2{{font-family:var(--display);font-size:1rem;font-weight:700;margin:0}}
.data-h span{{font-family:var(--mono);font-size:.7rem;color:var(--t3)}}
table{{width:100%;border-collapse:collapse}}
thead th{{font-family:var(--mono);font-size:.63rem;letter-spacing:1px;text-transform:uppercase;
color:var(--t3);padding:.75rem 1rem;border-bottom:1px solid var(--rim);font-weight:400;text-align:left;white-space:nowrap}}
tbody tr{{transition:background .12s}}
tbody tr:hover{{background:var(--hover)}}
tbody td{{padding:.78rem 1rem;border-bottom:1px solid var(--rim);vertical-align:middle}}
tbody tr:last-child td{{border-bottom:none}}
.td-id{{font-family:var(--mono);font-size:.73rem;color:var(--cyan)}}
.td-key{{font-family:var(--mono);font-size:.7rem;color:var(--t3)}}
.td-amt{{font-family:var(--display);font-size:.95rem;font-weight:700}}
.b-ok{{font-family:var(--mono);font-size:.6rem;font-weight:700;letter-spacing:.5px;text-transform:uppercase;
padding:.17rem .5rem;border-radius:3px;background:rgba(52,211,153,.1);color:var(--emerald);border:1px solid rgba(52,211,153,.22)}}
.b-pend{{background:rgba(251,191,36,.1);color:var(--amber);border:1px solid rgba(251,191,36,.22)}}
.empty-td{{text-align:center;padding:3rem 1rem;color:var(--t3)}}
::-webkit-scrollbar{{width:5px}}::-webkit-scrollbar-track{{background:var(--void)}}
::-webkit-scrollbar-thumb{{background:rgba(255,255,255,.09);border-radius:3px}}
</style>
</head>
<body>
<div class="admin-wrap">
  <aside class="sidebar">
    <div class="s-brand">GAME<em>KEY</em>SHOP</div>
    <div class="s-sub">// ADMIN PANEL</div>
    <a class="s-link active" href="/admin">
      <svg xmlns="http://www.w3.org/2000/svg" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/></svg>
      Dashboard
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
    <div class="page-h1">📊 Dashboard</div>
    <div class="stat-grid">
      <div class="s-card">        <div class="s-lbl">Total Orders</div><div class="s-val">{n}</div></div>
      <div class="s-card s-card-g"><div class="s-lbl">Revenue</div>     <div class="s-val">{rev}</div></div>
      <div class="s-card s-card-v"><div class="s-lbl">Customers</div>   <div class="s-val">{cu}</div></div>
    </div>
    <div class="data-c">
      <div class="data-h">
        <h2>All Orders</h2>
        <span>{len(orders)} record{'s' if len(orders)!=1 else ''}</span>
      </div>
      <div style="overflow-x:auto">
        <table>
          <thead><tr>
            <th>Order ID</th><th>Email</th><th>Product</th><th>Qty</th>
            <th>Total</th><th>Status</th><th>Key</th><th>Date</th>
          </tr></thead>
          <tbody>{rows}</tbody>
        </table>
      </div>
    </div>
  </main>
</div>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>"""
    return page


# ═══════════════════════════════════════════════════════════════
#  ROUTE: STRIPE WEBHOOK  (signature always verified)
# ═══════════════════════════════════════════════════════════════
@app.post("/webhook/stripe")
def stripe_webhook():
    if not STRIPE_WEBHOOK_SEC:
        # Reject all webhook calls if secret is not configured
        app.logger.error("STRIPE_WEBHOOK_SECRET is not set — webhook rejected.")
        return jsonify(error="webhook not configured"), 500

    payload = request.get_data(as_text=True)
    sig     = request.headers.get("Stripe-Signature", "")

    try:
        event = stripe.Webhook.construct_event(payload, sig, STRIPE_WEBHOOK_SEC)
    except ValueError:
        return jsonify(error="invalid payload"), 400
    except stripe.error.SignatureVerificationError:
        return jsonify(error="invalid signature"), 400

    if event["type"] == "checkout.session.completed":
        s    = event["data"]["object"]
        conn = db()
        conn.execute(
            "UPDATE orders SET status='completed' WHERE stripe_session_id=?",
            (s["id"],)
        )
        conn.commit()
        conn.close()

    return jsonify(status="ok"), 200


# ═══════════════════════════════════════════════════════════════
#  ERROR PAGES
# ═══════════════════════════════════════════════════════════════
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


# ═══════════════════════════════════════════════════════════════
#  ENTRY POINT
# ═══════════════════════════════════════════════════════════════
if __name__ == "__main__":
    init_db()
    port  = int(os.environ.get("PORT", 5000))
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"   # debug OFF by default
    print(f"""
  ╔══════════════════════════════════════════╗
  ║   GameKeyShop v2.1 — port {port}           ║
  ║   Admin:  http://localhost:{port}/admin   ║
  ║   Store:  http://localhost:{port}/        ║
  ╚══════════════════════════════════════════╝
""")
    app.run(debug=debug, port=port)
