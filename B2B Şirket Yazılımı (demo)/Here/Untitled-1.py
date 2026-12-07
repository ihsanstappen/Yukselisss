# -*- coding: utf-8 -*-
"""
B2B Sipariş ve Stok Yönetim Portalı (Demo / Portföy Sürümü)
Çalıştırma: python app.py
"""
import os
import re
import secrets
import sqlite3
import time
from datetime import timedelta
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

# ----------------------------------------------------------------------------
# Ayarlar
# ----------------------------------------------------------------------------
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.environ.get("DB_PATH", os.path.join(BASE_DIR, "b2b_demo.db"))
KEY_PATH = os.path.join(BASE_DIR, ".secret_key")
COMPANY = os.environ.get("COMPANY_NAME", "Örnek B2B Tedarik A.Ş.")

STATUS_PENDING = "Onay Bekliyor"
STATUS_PREPARING = "Hazırlanıyor"
STATUS_DONE = "Tamamlandı"
STATUS_CANCELLED = "İptal Edildi"
ORDER_STATUSES = [STATUS_PENDING, STATUS_PREPARING, STATUS_DONE, STATUS_CANCELLED]

LOW_STOCK_LIMIT = 10
MAX_FAILED_LOGINS = 5
LOCK_SECONDS = 300


class OrderValidationError(Exception):
    """Kullanıcıya güvenli şekilde gösterilebilecek iş kuralı hataları."""


def load_secret_key():
    """Gizli anahtarı ortam değişkeninden okur; yoksa yerel dosyada üretir."""
    env_key = os.environ.get("SECRET_KEY", "").strip()
    if env_key:
        return env_key
    if os.path.exists(KEY_PATH):
        with open(KEY_PATH, "r", encoding="utf-8") as f:
            return f.read().strip()
    key = secrets.token_hex(32)
    with open(KEY_PATH, "w", encoding="utf-8") as f:
        f.write(key)
    return key


app = Flask(__name__)
app.config.update(
    SECRET_KEY=load_secret_key(),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("HTTPS_ENABLED", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    MAX_CONTENT_LENGTH=1024 * 1024,
)

# ----------------------------------------------------------------------------
# Veritabanı
# ----------------------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin','customer')),
    company_name TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    price REAL NOT NULL DEFAULT 0,
    stock INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    status TEXT NOT NULL DEFAULT 'Onay Bekliyor',
    total REAL NOT NULL DEFAULT 0,
    note TEXT DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS order_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
    product_id INTEGER REFERENCES products(id) ON DELETE SET NULL,
    code TEXT NOT NULL,
    name TEXT NOT NULL,
    unit_price REAL NOT NULL,
    qty INTEGER NOT NULL
);
"""


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def q(sql, args=(), one=False):
    cur = get_db().execute(sql, args)
    rows = cur.fetchall()
    return (rows[0] if rows else None) if one else rows


def hash_pw(pw):
    return generate_password_hash(pw, method="pbkdf2:sha256")


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript(SCHEMA)
    has_admin = db.execute("SELECT 1 FROM users WHERE role='admin'").fetchone()
    if not has_admin:
        db.execute(
            "INSERT INTO users (username,password_hash,role,company_name) VALUES (?,?,?,?)",
            ("admin", hash_pw("DemoAdmin@2026"), "admin", COMPANY + " Yönetim")
        )
        db.execute(
            "INSERT INTO users (username,password_hash,role,company_name) VALUES (?,?,?,?)",
            ("musteri", hash_pw("DemoMusteri@2026"), "customer", "Örnek Müşteri Ltd. Şti.")
        )
        samples = [
            ("PRD-001", "Standart Koli 30x30x30 cm (5 Kat)", 18.50, 500),
            ("PRD-002", "Standart Koli 40x30x20 cm (3 Kat)", 12.75, 800),
            ("PRD-003", "Endüstriyel Streç Film 50 cm - 2.5 kg", 145.00, 120),
            ("PRD-004", "Ambalaj Bandı Şeffaf 45mm x 100m", 22.00, 600),
            ("PRD-005", "Ambalaj Bandı Kahverengi 45mm x 100m", 21.00, 450),
            ("PRD-006", "Balonlu Koruyucu Naylon 1.20 m x 100 m", 480.00, 35),
        ]
        db.executemany("INSERT INTO products (code,name,price,stock) VALUES (?,?,?,?)", samples)
        db.commit()
        print("\n" + "=" * 60)
        print(" DEMO VERİTABANI OLUŞTURULDU - GİRİŞ BİLGİLERİ")
        print("  ADMIN   -> kullanıcı: admin   | şifre: DemoAdmin@2026")
        print("  MÜŞTERİ -> kullanıcı: musteri | şifre: DemoMusteri@2026")
        print("=" * 60 + "\n")
    db.commit()
    db.close()


init_db()

# ----------------------------------------------------------------------------
# Yardımcılar
# ----------------------------------------------------------------------------
TR_MAP = str.maketrans("çğıöşüÇĞİÖŞÜ", "cgiosuCGIOSU")


def slugify(text):
    text = text.translate(TR_MAP).lower()
    text = re.sub(r"[^a-z0-9]+", "", text)
    return text[:20] or "musteri"


def unique_username(base):
    candidate, n = base, 1
    while q("SELECT 1 FROM users WHERE username=?", (candidate,), one=True):
        n += 1
        candidate = f"{base}{n}"
    return candidate


def validate_password_strength(pw):
    """En az 8 karakter, 1 büyük harf, 1 küçük harf ve 1 rakam kontrolü."""
    if len(pw) < 8:
        return False
    if not re.search(r"[a-z]", pw):
        return False
    if not re.search(r"[A-Z]", pw):
        return False
    if not re.search(r"\d", pw):
        return False
    return True


def generate_password(length=12):
    letters = "abcdefghjkmnpqrstuvwxyz"
    upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    digits = "23456789"
    symbols = "@#$%&*!?"
    pw = [
        secrets.choice(letters),
        secrets.choice(upper),
        secrets.choice(digits),
        secrets.choice(symbols),
    ]
    pool = letters + upper + digits + symbols
    pw += [secrets.choice(pool) for _ in range(length - 4)]
    secrets.SystemRandom().shuffle(pw)
    return "".join(pw)


def parse_price(raw):
    raw = (raw or "").strip().replace(" ", "")
    if "," in raw and "." in raw:
        raw = raw.replace(".", "").replace(",", ".")
    else:
        raw = raw.replace(",", ".")
    value = float(raw)
    if value < 0:
        raise ValueError
    return round(value, 2)


def parse_int(raw, minimum=0):
    value = int((raw or "").strip())
    if value < minimum:
        raise ValueError
    return value


@app.template_filter("tl")
def tl_filter(value):
    value = float(value or 0)
    s = f"{value:,.2f}"
    return s.replace(",", "X").replace(".", ",").replace("X", ".") + " ₺"


@app.template_filter("status_class")
def status_class(status):
    return {
        STATUS_PENDING: "warning",
        STATUS_PREPARING: "info",
        STATUS_DONE: "success",
        STATUS_CANCELLED: "secondary",
    }.get(status, "secondary")


# ----------------------------------------------------------------------------
# Güvenlik: Oturum, CSRF, Yetki ve HTTP Başlıkları
# ----------------------------------------------------------------------------
def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]


@app.context_processor
def inject_globals():
    return dict(
        csrf_token=csrf_token,
        COMPANY=COMPANY,
        me=g.get("user"),
        ORDER_STATUSES=ORDER_STATUSES,
    )


@app.before_request
def load_user_and_check_csrf():
    g.user = None
    uid = session.get("uid")
    if uid:
        user = q("SELECT * FROM users WHERE id=?", (uid,), one=True)
        if user and user["is_active"]:
            g.user = user
        else:
            session.clear()
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        if not sent or not secrets.compare_digest(sent, session.get("_csrf", "")):
            abort(400, "Geçersiz istek (CSRF doğrulaması başarısız).")


@app.after_request
def security_headers(resp):
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def login_required(view):
    @wraps(view)
    def wrapped(*a, **kw):
        if not g.user:
            return redirect(url_for("login"))
        return view(*a, **kw)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*a, **kw):
        if g.user["role"] != "admin":
            abort(403)
        return view(*a, **kw)
    return wrapped


def customer_required(view):
    @wraps(view)
    @login_required
    def wrapped(*a, **kw):
        if g.user["role"] != "customer":
            return redirect(url_for("admin_dashboard"))
        return view(*a, **kw)
    return wrapped


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
def error_page(e):
    return render_template("error.html", error=e), e.code


# ----------------------------------------------------------------------------
# Giriş / Çıkış ve Brute-Force Koruması
# ----------------------------------------------------------------------------
FAILED = {}  # {(ip, kullanıcı): [sayı, son_zaman]}


def cleanup_failed_records(now):
    expired = [k for k, v in FAILED.items() if now - v[1] > LOCK_SECONDS]
    for k in expired:
        FAILED.pop(k, None)


def is_locked(key):
    now = time.time()
    cleanup_failed_records(now)
    rec = FAILED.get(key)
    if not rec:
        return False
    return rec[0] >= MAX_FAILED_LOGINS


@app.route("/")
def index():
    if not g.user:
        return redirect(url_for("login"))
    if g.user["role"] == "admin":
        return redirect(url_for("admin_dashboard"))
    return redirect(url_for("products"))


@app.route("/giris", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("index"))
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        key = (request.remote_addr, username)
        if is_locked(key):
            flash("Çok fazla hatalı deneme. Lütfen birkaç dakika sonra tekrar deneyin.", "danger")
            return render_template("login.html")
        user = q("SELECT * FROM users WHERE username=?", (username,), one=True)
        if user and check_password_hash(user["password_hash"], password):
            if not user["is_active"]:
                flash("Hesabınız pasif durumdadır. Lütfen yönetici ile iletişime geçin.", "danger")
                return render_template("login.html")
            FAILED.pop(key, None)
            session.clear()
            session.permanent = True
            session["uid"] = user["id"]
            return redirect(url_for("index"))
        rec = FAILED.setdefault(key, [0, time.time()])
        rec[0] += 1
        rec[1] = time.time()
        flash("Kullanıcı adı veya şifre hatalı.", "danger")
    return render_template("login.html")


@app.route("/cikis", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/sifre-degistir", methods=["GET", "POST"])
@login_required
def change_password():
    if request.method == "POST":
        old = request.form.get("old", "")
        new = request.form.get("new", "")
        again = request.form.get("again", "")
        if not check_password_hash(g.user["password_hash"], old):
            flash("Mevcut şifre hatalı.", "danger")
        elif not validate_password_strength(new):
            flash("Yeni şifre en az 8 karakter olmalı; büyük harf, küçük harf ve rakam içermelidir.", "danger")
        elif new != again:
            flash("Yeni şifreler eşleşmiyor.", "danger")
        else:
            db = get_db()
            db.execute("UPDATE users SET password_hash=? WHERE id=?", (hash_pw(new), g.user["id"]))
            db.commit()
            flash("Şifreniz güncellendi.", "success")
            return redirect(url_for("index"))
    return render_template("change_password.html")


# ----------------------------------------------------------------------------
# MÜŞTERİ PANELİ
# ----------------------------------------------------------------------------
@app.route("/urunler")
@customer_required
def products():
    rows = q("SELECT * FROM products ORDER BY name")
    return render_template("products.html", products=rows)


@app.route("/siparis-ver", methods=["POST"])
@customer_required
def place_order():
    db = get_db()
    items = []
    for p in q("SELECT * FROM products"):
        raw = request.form.get(f"qty_{p['id']}", "").strip()
        if raw in ("", "0"):
            continue
        try:
            qty = parse_int(raw, 1)
        except ValueError:
            flash(f"'{p['name']}' için geçersiz adet.", "danger")
            return redirect(url_for("products"))
        if qty > p["stock"]:
            flash(f"'{p['name']}' için stok yetersiz. Mevcut stok: {p['stock']}", "danger")
            return redirect(url_for("products"))
        items.append((p, qty))

    if not items:
        flash("Sipariş için en az bir ürüne adet girmelisiniz.", "warning")
        return redirect(url_for("products"))

    try:
        total = round(sum(p["price"] * qty for p, qty in items), 2)
        cur = db.execute(
            "INSERT INTO orders (user_id,status,total,note) VALUES (?,?,?,?)",
            (g.user["id"], STATUS_PENDING, total, request.form.get("note", "").strip()[:500]),
        )
        order_id = cur.lastrowid
        for p, qty in items:
            upd = db.execute(
                "UPDATE products SET stock = stock - ? WHERE id=? AND stock >= ?",
                (qty, p["id"], qty),
            )
            if upd.rowcount != 1:
                raise OrderValidationError(f"'{p['name']}' stoğu güncellendi, lütfen tekrar deneyin.")
            db.execute(
                "INSERT INTO order_items (order_id,product_id,code,name,unit_price,qty) "
                "VALUES (?,?,?,?,?,?)",
                (order_id, p["id"], p["code"], p["name"], p["price"], qty),
            )
        db.commit()
    except OrderValidationError as exc:
        db.rollback()
        flash(str(exc), "danger")
        return redirect(url_for("products"))
    except Exception:
        db.rollback()
        flash("Sipariş işlemi sırasında beklenmeyen bir hata oluştu. Lütfen tekrar deneyin.", "danger")
        return redirect(url_for("products"))

    flash(f"Siparişiniz alındı. Sipariş No: #{order_id}", "success")
    return redirect(url_for("order_detail", order_id=order_id))


@app.route("/siparislerim")
@customer_required
def my_orders():
    rows = q("SELECT * FROM orders WHERE user_id=? ORDER BY id DESC", (g.user["id"],))
    return render_template("my_orders.html", orders=rows)


@app.route("/siparis/<int:order_id>")
@login_required
def order_detail(order_id):
    order = q(
        "SELECT o.*, u.company_name, u.username FROM orders o "
        "JOIN users u ON u.id=o.user_id WHERE o.id=?",
        (order_id,),
        one=True,
    )
    if not order:
        abort(404)
    if g.user["role"] != "admin" and order["user_id"] != g.user["id"]:
        abort(404)
    items = q("SELECT * FROM order_items WHERE order_id=?", (order_id,))
    return render_template("order_detail.html", order=order, items=items)


# ----------------------------------------------------------------------------
# ADMİN PANELİ
# ----------------------------------------------------------------------------
@app.route("/admin")
@admin_required
def admin_dashboard():
    stats = {
        "products": q("SELECT COUNT(*) c FROM products", one=True)["c"],
        "customers": q("SELECT COUNT(*) c FROM users WHERE role='customer'", one=True)["c"],
        "pending": q("SELECT COUNT(*) c FROM orders WHERE status=?", (STATUS_PENDING,), one=True)["c"],
        "revenue": q(
            "SELECT COALESCE(SUM(total),0) s FROM orders WHERE status!=?",
            (STATUS_CANCELLED,),
            one=True,
        )["s"],
    }
    low = q("SELECT * FROM products WHERE stock <= ? ORDER BY stock", (LOW_STOCK_LIMIT,))
    recent = q(
        "SELECT o.*, u.company_name FROM orders o JOIN users u ON u.id=o.user_id "
        "ORDER BY o.id DESC LIMIT 8"
    )
    return render_template(
        "admin_dashboard.html",
        stats=stats,
        low=low,
        recent=recent,
        limit=LOW_STOCK_LIMIT,
    )


@app.route("/admin/urunler")
@admin_required
def admin_products():
    return render_template("admin_products.html", products=q("SELECT * FROM products ORDER BY name"))


@app.route("/admin/urunler/ekle", methods=["POST"])
@admin_required
def admin_product_add():
    code = request.form.get("code", "").strip().upper()
    name = request.form.get("name", "").strip()
    try:
        price = parse_price(request.form.get("price"))
        stock = parse_int(request.form.get("stock"), 0)
    except (ValueError, TypeError):
        flash("Fiyat veya stok değeri geçersiz.", "danger")
        return redirect(url_for("admin_products"))
    if not code or not name:
        flash("Ürün kodu ve adı zorunludur.", "danger")
        return redirect(url_for("admin_products"))
    if q("SELECT 1 FROM products WHERE code=?", (code,), one=True):
        flash(f"'{code}' kodlu ürün zaten var.", "danger")
        return redirect(url_for("admin_products"))
    db = get_db()
    db.execute("INSERT INTO products (code,name,price,stock) VALUES (?,?,?,?)", (code, name, price, stock))
    db.commit()
    flash("Ürün eklendi.", "success")
    return redirect(url_for("admin_products"))


@app.route("/admin/urunler/<int:pid>/guncelle", methods=["POST"])
@admin_required
def admin_product_update(pid):
    name = request.form.get("name", "").strip()
    try:
        price = parse_price(request.form.get("price"))
        stock = parse_int(request.form.get("stock"), 0)
    except (ValueError, TypeError):
        flash("Fiyat veya stok değeri geçersiz.", "danger")
        return redirect(url_for("admin_products"))
    if not name:
        flash("Ürün adı boş olamaz.", "danger")
        return redirect(url_for("admin_products"))
    db = get_db()
    db.execute("UPDATE products SET name=?, price=?, stock=? WHERE id=?", (name, price, stock, pid))
    db.commit()
    flash("Ürün güncellendi.", "success")
    return redirect(url_for("admin_products"))


@app.route("/admin/urunler/<int:pid>/sil", methods=["POST"])
@admin_required
def admin_product_delete(pid):
    db = get_db()
    db.execute("DELETE FROM products WHERE id=?", (pid,))
    db.commit()
    flash("Ürün silindi (geçmiş siparişlerdeki kayıtlar korunur).", "success")
    return redirect(url_for("admin_products"))


def customer_summary():
    return q(
        """
        SELECT u.*, COUNT(o.id) AS order_count, COALESCE(SUM(o.total),0) AS order_total
        FROM users u
        LEFT JOIN orders o ON o.user_id=u.id AND o.status != ?
        WHERE u.role='customer'
        GROUP BY u.id ORDER BY u.company_name
        """,
        (STATUS_CANCELLED,),
    )


@app.route("/admin/musteriler")
@admin_required
def admin_customers():
    return render_template("admin_customers.html", customers=customer_summary())


def resolve_password(mode, manual):
    if mode == "manual":
        if not validate_password_strength(manual):
            return None
        return manual
    return generate_password()


@app.route("/admin/musteriler/ekle", methods=["POST"])
@admin_required
def admin_customer_add():
    company = request.form.get("company", "").strip()
    username = request.form.get("username", "").strip().lower()
    mode = request.form.get("pw_mode", "auto")
    manual = request.form.get("password", "")
    if not company:
        flash("Firma / Müşteri adı zorunludur.", "danger")
        return redirect(url_for("admin_customers"))
    if username:
        if not re.fullmatch(r"[a-z0-9._-]{3,30}", username):
            flash("Kullanıcı adı 3-30 karakter olmalı; sadece küçük harf, rakam, nokta, tire ve alt çizgi.", "danger")
            return redirect(url_for("admin_customers"))
        if q("SELECT 1 FROM users WHERE username=?", (username,), one=True):
            flash("Bu kullanıcı adı zaten kullanılıyor.", "danger")
            return redirect(url_for("admin_customers"))
    else:
        username = unique_username(slugify(company))
    password = resolve_password(mode, manual)
    if password is None:
        flash("Elle belirlenen şifre en az 8 karakter olmalı; büyük harf, küçük harf ve rakam içermelidir.", "danger")
        return redirect(url_for("admin_customers"))
    db = get_db()
    db.execute(
        "INSERT INTO users (username,password_hash,role,company_name) VALUES (?,?,?,?)",
        (username, hash_pw(password), "customer", company),
    )
    db.commit()
    return render_template(
        "credentials.html",
        company=company,
        username=username,
        password=password,
        title="Müşteri hesabı oluşturuldu",
    )


@app.route("/admin/musteriler/<int:uid>/sifre-sifirla", methods=["POST"])
@admin_required
def admin_customer_reset(uid):
    user = q("SELECT * FROM users WHERE id=? AND role='customer'", (uid,), one=True)
    if not user:
        abort(404)
    password = resolve_password(request.form.get("pw_mode", "auto"), request.form.get("password", ""))
    if password is None:
        flash("Elle belirlenen şifre en az 8 karakter olmalı; büyük harf, küçük harf ve rakam içermelidir.", "danger")
        return redirect(url_for("admin_customers"))
    db = get_db()
    db.execute("UPDATE users SET password_hash=? WHERE id=?", (hash_pw(password), uid))
    db.commit()
    return render_template(
        "credentials.html",
        company=user["company_name"],
        username=user["username"],
        password=password,
        title="Şifre sıfırlandı",
    )


@app.route("/admin/musteriler/<int:uid>/durum", methods=["POST"])
@admin_required
def admin_customer_toggle(uid):
    user = q("SELECT * FROM users WHERE id=? AND role='customer'", (uid,), one=True)
    if not user:
        abort(404)
    new_state = 0 if user["is_active"] else 1
    db = get_db()
    db.execute("UPDATE users SET is_active=? WHERE id=?", (new_state, uid))
    db.commit()
    flash(
        f"{user['company_name']} hesabı {'aktif edildi' if new_state else 'pasife alındı; girişi kapatıldı'}.",
        "success" if new_state else "warning",
    )
    return redirect(url_for("admin_customers"))


@app.route("/admin/siparisler")
@admin_required
def admin_orders():
    status = request.args.get("durum", "")
    cust = request.args.get("musteri", type=int)
    sql = "SELECT o.*, u.company_name FROM orders o JOIN users u ON u.id=o.user_id WHERE 1=1"
    args = []
    if status in ORDER_STATUSES:
        sql += " AND o.status=?"
        args.append(status)
    if cust:
        sql += " AND o.user_id=?"
        args.append(cust)
    sql += " ORDER BY o.id DESC"
    return render_template(
        "admin_orders.html",
        orders=q(sql, args),
        customers=customer_summary(),
        f_status=status,
        f_cust=cust,
    )


@app.route("/admin/siparis/<int:order_id>/durum", methods=["POST"])
@admin_required
def admin_order_status(order_id):
    new = request.form.get("status", "")s
    order = q("SELECT * FROM orders WHERE id=?", (order_id,), one=True)
    if not order or new not in ORDER_STATUSES:
        abort(400)
    old = order["status"]
    db = get_db()
    try:
        items = q("SELECT * FROM order_items WHERE order_id=?", (order_id,))
        if new == STATUS_CANCELLED and old != STATUS_CANCELLED:
            for it in items:
                if it["product_id"]:
                    db.execute("UPDATE products SET stock = stock + ? WHERE id=?", (it["qty"], it["product_id"]))
        elif old == STATUS_CANCELLED and new != STATUS_CANCELLED:
            for it in items:
                if it["product_id"]:
                    upd = db.execute(
                        "UPDATE products SET stock = stock - ? WHERE id=? AND stock >= ?",
                        (it["qty"], it["product_id"], it["qty"]),
                    )
                    if upd.rowcount != 1:
                        raise OrderValidationError(f"'{it['name']}' için stok yetersiz.")
        db.execute("UPDATE orders SET status=? WHERE id=?", (new, order_id))
        db.commit()
        flash("Sipariş durumu güncellendi.", "success")
    except OrderValidationError as exc:
        db.rollback()
        flash(str(exc), "danger")
    except Exception:
        db.rollback()
        flash("Sipariş durumu güncellenirken bir hata oluştu.", "danger")
    return redirect(url_for("order_detail", order_id=order_id))


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    app.run(host=host, port=port, debug=False)