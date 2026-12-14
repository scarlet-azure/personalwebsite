import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import sqlite3
import uuid
from collections import OrderedDict
from datetime import datetime, timedelta
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

import click
import requests
from dotenv import load_dotenv
from flask import (
    Flask,
    Response,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from markupsafe import Markup, escape
from flask_login import (
    LoginManager,
    UserMixin,
    current_user,
    login_required,
    login_user,
    logout_user,
)
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import case, func
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

try:
    from PIL import Image
    HAS_PIL = True
except Exception:
    HAS_PIL = False

load_dotenv()

app = Flask(__name__)
logging.basicConfig(level=logging.INFO)

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
INSTANCE_DIR = os.path.abspath(os.getenv("INSTANCE_DIR") or os.path.join(BASE_DIR, "instance"))
UPLOAD_DIR = os.path.abspath(os.getenv("UPLOAD_DIR") or os.path.join(BASE_DIR, "static", "uploads"))
os.makedirs(INSTANCE_DIR, exist_ok=True)
os.makedirs(UPLOAD_DIR, exist_ok=True)

# Trust reverse proxy headers (Nginx / Cloudflare) safely when deployed on VPS
TRUSTED_PROXY_COUNT = max(0, int(os.getenv("TRUSTED_PROXY_COUNT", "1")))
if TRUSTED_PROXY_COUNT > 0:
    app.wsgi_app = ProxyFix(
        app.wsgi_app,
        x_for=TRUSTED_PROXY_COUNT,
        x_proto=TRUSTED_PROXY_COUNT,
        x_host=TRUSTED_PROXY_COUNT,
        x_prefix=TRUSTED_PROXY_COUNT,
    )

# =========================================================================
# KONFIGURASI DATABASE & KEAMANAN APLIKASI
# =========================================================================
app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{os.path.join(INSTANCE_DIR, 'database.db')}"
app.config["SQLALCHEMY_BINDS"] = {
    "admin_db": f"sqlite:///{os.path.join(INSTANCE_DIR, 'admin.db')}",
    "contact_db": f"sqlite:///{os.path.join(INSTANCE_DIR, 'contact.db')}",
    "showcase_db": f"sqlite:///{os.path.join(INSTANCE_DIR, 'showcase.db')}",
}
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

WEAK_SECRET_KEYS = {
    "",
    "default-fallback-key-12345",
    "bebas-isi-apa-saja-yang-panjang-dan-rahasia-12345",
    "surya-abadi-printing-app-key-2026-super-secret!",
    "changeme",
    "secret",
}
_env_secret = (os.getenv("SECRET_KEY") or "").strip()
if _env_secret in WEAK_SECRET_KEYS or len(_env_secret) < 32:
    app.logger.critical(
        "SECRET_KEY tidak diset atau lemah (<32 karakter). Menggunakan kunci acak sementara "
        "(session akan reset saat restart). Segera set SECRET_KEY kuat di .env!"
    )
    _env_secret = secrets.token_hex(32)

app.config["SECRET_KEY"] = _env_secret
_cookie_secure = os.getenv("SESSION_COOKIE_SECURE", "true").strip().lower() in {"1", "true", "yes"}
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = _cookie_secure
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["REMEMBER_COOKIE_HTTPONLY"] = True
app.config["REMEMBER_COOKIE_SECURE"] = _cookie_secure
app.config["REMEMBER_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # Batas upload maksimal 5 MB
app.config["UPLOAD_FOLDER"] = UPLOAD_DIR
app.config["TURNSTILE_SITE_KEY"] = os.getenv("TURNSTILE_SITE_KEY", "0x4AAAAAAD0LM9HHwL8_4Afh")
app.config["TURNSTILE_ENABLED"] = os.getenv("TURNSTILE_ENABLED", "true").strip().lower() in {
    "1",
    "true",
    "yes",
}
app.config["TURNSTILE_ALLOWED_HOSTNAMES"] = {
    h.strip().lower()
    for h in os.getenv(
        "TURNSTILE_ALLOWED_HOSTNAMES",
        "danielsetiawan.com,www.danielsetiawan.com,localhost,127.0.0.1",
    ).split(",")
    if h.strip()
}
app.config["CSRF_ENABLED"] = True
app.config["GEOLOCATION_ENABLED"] = os.getenv("GEOLOCATION_ENABLED", "true").strip().lower() in {
    "1",
    "true",
    "yes",
}
app.config["BOOKING_URL"] = (os.getenv("BOOKING_URL") or "").strip()

db = SQLAlchemy(app)

EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp", "gif"}
ALLOWED_MIME_TYPES = {
    "image/png",
    "image/jpeg",
    "image/jpg",
    "image/webp",
    "image/gif",
}
ALLOWED_ACHIEVEMENT_TYPES = {"org", "award", "pub", "cert"}
ALLOWED_CLICK_BUTTONS = {"facebook", "instagram", "github", "email", "linkedin"}
ALLOWED_PUBLIC_PATHS = {"/", "/resume", "/showcase", "/notes", "/contact"}

# Dummy hash untuk mencegah timing attack enumerasi username saat login
DUMMY_PASSWORD_HASH = generate_password_hash("dummy-timing-guard-password-never-used")

# Signatures berbahaya yang tidak boleh ada pada berkas upload gambar
SUSPICIOUS_FILE_PATTERNS = (
    b"<script",
    b"<?php",
    b"<svg",
    b"<!doctype html",
    b"<html",
    b"javascript:",
    b"onerror=",
    b"onload=",
)


def jakarta_now():
    return datetime.now(ZoneInfo("Asia/Jakarta")).replace(tzinfo=None)


def _get_lang():
    lang = request.args.get("lang", "id")
    return lang if lang in ("id", "en") else "id"


def _load_or_new(model_cls, raw_id, label):
    """Ambil record berdasarkan ID form atau buat baru. Mengembalikan (obj, error_response)."""
    cleaned = (raw_id or "").strip()
    if cleaned and cleaned != "new":
        try:
            parsed_id = int(cleaned)
        except ValueError:
            return None, (jsonify({"status": "error", "message": f"ID {label} tidak valid."}), 400)
        obj = db.session.get(model_cls, parsed_id)
        if not obj:
            return None, (jsonify({"status": "error", "message": f"Data {label} tidak ditemukan."}), 404)
        return obj, None
    obj = model_cls()
    db.session.add(obj)
    return obj, None


def _delete_record(model_cls, record_id, success_msg, image_attr=None):
    """Helper penghapusan generik untuk seluruh rute delete admin."""
    obj = db.session.get(model_cls, record_id)
    if not obj:
        return jsonify({"status": "error", "message": "Data tidak ditemukan."}), 404
    try:
        filename = getattr(obj, image_attr, None) if image_attr else None
        db.session.delete(obj)
        db.session.commit()
        if filename:
            remove_uploaded_file_safely(filename)
        return jsonify({"status": "success", "message": success_msg}), 200
    except Exception:
        db.session.rollback()
        app.logger.exception("Gagal menghapus %s id=%s", model_cls.__name__, record_id)
        return jsonify({"status": "error", "message": "Gagal menghapus data."}), 500


# =========================================================================
# VALIDASI INPUT, URL, PASSWORD, DAN UPLOAD FILE
# =========================================================================
def clean_text(value, max_len=None, allow_newlines=False):
    if value is None:
        return ""
    text = str(value).replace("\x00", "").strip()
    if not allow_newlines:
        text = re.sub(r"[\r\n]+", " ", text)
    if max_len is not None and len(text) > max_len:
        return None
    return text


def slugify(text, fallback="item"):
    raw = re.sub(r"[^a-z0-9]+", "-", (text or "").lower()).strip("-")
    return (raw[:80] or fallback)


def estimate_reading_time(text):
    words = len(re.findall(r"\w+", text or ""))
    return max(1, round(words / 200))


def render_safe_markdown(md_text):
    """Konversi Markdown sederhana ke HTML aman (100% HTML-escaped dulu, anti XSS)."""
    if not md_text:
        return Markup("")

    lines = str(md_text).replace("\r\n", "\n").split("\n")
    html_parts = []
    in_code = False
    code_lines = []
    in_list = False
    para_lines = []

    def flush_paragraph():
        nonlocal para_lines
        if para_lines:
            joined = "<br>".join(format_inline_md(line) for line in para_lines)
            html_parts.append(f'<p class="ds-ink-2 text-sm leading-relaxed mb-4">{joined}</p>')
            para_lines = []

    def flush_list():
        nonlocal in_list
        if in_list:
            html_parts.append("</ul>")
            in_list = False

    def format_inline_md(raw_line):
        escaped = str(escape(raw_line))
        escaped = re.sub(
            r"`([^`]+)`",
            r'<code class="ds-tag px-1.5 py-0.5 rounded font-mono text-xs ds-accent">\1</code>',
            escaped,
        )
        escaped = re.sub(r"\*\*([^*]+)\*\*", r'<strong class="font-semibold ds-ink">\1</strong>', escaped)
        escaped = re.sub(r"\*([^*]+)\*", r"<em>\1</em>", escaped)
        return escaped

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("```"):
            flush_paragraph()
            flush_list()
            if in_code:
                code_html = str(escape("\n".join(code_lines)))
                html_parts.append(
                    f'<pre class="overflow-x-auto rounded-xl bg-[#0d0f11] border border-[#2a3038] p-4 mb-5 text-xs font-mono text-teal-300"><code>{code_html}</code></pre>'
                )
                code_lines = []
                in_code = False
            else:
                in_code = True
            continue

        if in_code:
            code_lines.append(line)
            continue

        if not stripped:
            flush_paragraph()
            flush_list()
            continue

        if stripped.startswith("### "):
            flush_paragraph()
            flush_list()
            html_parts.append(
                f'<h3 class="font-display text-base font-bold ds-ink mt-6 mb-2">{format_inline_md(stripped[4:])}</h3>'
            )
        elif stripped.startswith("## "):
            flush_paragraph()
            flush_list()
            html_parts.append(
                f'<h2 class="font-display text-lg font-extrabold ds-ink mt-7 mb-3">{format_inline_md(stripped[3:])}</h2>'
            )
        elif stripped.startswith(("- ", "* ")):
            flush_paragraph()
            if not in_list:
                html_parts.append('<ul class="list-disc pl-5 space-y-1.5 mb-4 text-sm ds-ink-2">')
                in_list = True
            html_parts.append(f"<li>{format_inline_md(stripped[2:])}</li>")
        else:
            flush_list()
            para_lines.append(stripped)

    if in_code and code_lines:
        code_html = str(escape("\n".join(code_lines)))
        html_parts.append(
            f'<pre class="overflow-x-auto rounded-xl bg-[#0d0f11] border border-[#2a3038] p-4 mb-5 text-xs font-mono text-teal-300"><code>{code_html}</code></pre>'
        )
    flush_paragraph()
    flush_list()
    return Markup("\n".join(html_parts))


def sanitize_http_url(url_value, max_len=200):
    """Validasi ketat agar hanya menerima URL http/https yang sah atau kosong."""
    raw = clean_text(url_value, max_len=max_len, allow_newlines=False)
    if raw is None:
        return None, "URL melebihi panjang maksimal."
    if not raw or raw == "#":
        return "", None

    candidate = raw
    if "://" not in candidate:
        # Cegah skema berbahaya seperti javascript:alert(1) atau data:text/html
        if ":" in candidate.split("/", 1)[0]:
            return None, "Skema URL tidak diizinkan. Gunakan https:// atau http://."
        candidate = "https://" + candidate

    parsed = urlparse(candidate)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return None, "Format URL tidak valid. Gunakan https:// atau http://."

    if any(ch in candidate for ch in (" ", '"', "'", "<", ">")):
        return None, "URL mengandung karakter tidak valid."

    if len(candidate) > max_len:
        return None, "URL melebihi panjang maksimal."

    return candidate, None


def validate_password_strength(password):
    if not password or len(password) < 12:
        return False, "Password minimal 12 karakter."
    if not re.search(r"[A-Z]", password):
        return False, "Password harus mengandung minimal 1 huruf besar."
    if not re.search(r"[a-z]", password):
        return False, "Password harus mengandung minimal 1 huruf kecil."
    if not re.search(r"\d", password):
        return False, "Password harus mengandung minimal 1 angka."
    if not re.search(r"[^A-Za-z0-9]", password):
        return False, "Password harus mengandung minimal 1 karakter simbol."
    return True, None


def detect_image_format(data: bytes):
    """Deteksi format gambar asli berdasarkan magic bytes (bukan sekadar ekstensi)."""
    if len(data) < 12:
        return None
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    return None


def safe_upload_path(filename):
    """Pastikan target path selalu berada di dalam UPLOAD_FOLDER (anti path traversal)."""
    if not filename or "/" in filename or "\\" in filename or ".." in filename:
        return None
    upload_root = os.path.realpath(app.config["UPLOAD_FOLDER"])
    target_path = os.path.realpath(os.path.join(upload_root, filename))
    if os.path.commonpath([upload_root, target_path]) != upload_root:
        return None
    if target_path == upload_root:
        return None
    return target_path


def remove_uploaded_file_safely(filename):
    if not filename or filename == "default_placeholder.png":
        return
    img_path = safe_upload_path(filename)
    if img_path and os.path.isfile(img_path):
        try:
            os.remove(img_path)
        except OSError:
            app.logger.warning("Gagal menghapus berkas lama: %s", filename)


def validate_and_save_image(file_storage, prefix):
    """Validasi ekstensi, MIME, ukuran, magic bytes, pemindaian payload, dan simpan dengan nama acak."""
    if not file_storage or not file_storage.filename:
        return None, None

    orig_name = file_storage.filename.strip()
    if "." not in orig_name:
        return None, "Format file gambar tidak valid."

    ext = orig_name.rsplit(".", 1)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        return None, "Ekstensi file tidak diizinkan. Gunakan PNG, JPG, JPEG, WEBP, atau GIF."

    mimetype = (file_storage.mimetype or "").lower().strip()
    if mimetype and mimetype not in ALLOWED_MIME_TYPES and mimetype != "application/octet-stream":
        return None, "Tipe MIME file tidak diizinkan."

    raw_bytes = file_storage.read(app.config["MAX_CONTENT_LENGTH"] + 1)
    if not raw_bytes:
        return None, "File gambar kosong."
    if len(raw_bytes) > app.config["MAX_CONTENT_LENGTH"]:
        return None, "Ukuran file maksimal 5 MB."

    detected_fmt = detect_image_format(raw_bytes)
    if not detected_fmt:
        return None, "File bukan gambar asli yang valid (magic bytes ditolak)."

    expected_fmt = "jpg" if ext in {"jpg", "jpeg"} else ext
    if detected_fmt != expected_fmt:
        return None, "Ekstensi file tidak cocok dengan isi gambar sebenarnya."

    # Pemindaian ringan anti-polyglot / skrip tertanam
    lower_sample = raw_bytes.lower()
    for sig in SUSPICIOUS_FILE_PATTERNS:
        if sig in lower_sample:
            return None, "File ditolak oleh pemindai keamanan karena mengandung pola mencurigakan."

    # Verifikasi struktur gambar penuh jika Pillow tersedia
    if HAS_PIL:
        from io import BytesIO

        try:
            with Image.open(BytesIO(raw_bytes)) as img:
                img.verify()
        except Exception:
            return None, "File gambar rusak atau tidak dapat diverifikasi."

    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    safe_name = f"{prefix}_{jakarta_now().strftime('%Y%m%d%H%M%S')}_{uuid.uuid4().hex[:12]}.{detected_fmt}"
    dest_path = safe_upload_path(safe_name)
    if not dest_path:
        return None, "Path penyimpanan tidak valid."

    with open(dest_path, "wb") as fh:
        fh.write(raw_bytes)
    try:
        os.chmod(dest_path, 0o644)
    except OSError:
        pass

    return safe_name, None


# =========================================================================
# DATABASE UTAMA (database.db)
# =========================================================================
class ProfileSection(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    bio_id = db.Column(db.Text, nullable=False)
    bio_en = db.Column(db.Text, nullable=False)


class Experience(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title_id = db.Column(db.String(100), nullable=False)
    title_en = db.Column(db.String(100), nullable=False)
    company = db.Column(db.String(100), nullable=False)
    start_date = db.Column(db.Date, nullable=False)
    end_date = db.Column(db.Date, nullable=True)
    description_id = db.Column(db.Text, nullable=False)
    description_en = db.Column(db.Text, nullable=False)
    tech_stack = db.Column(db.String(200), nullable=False)


class Skill(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    category = db.Column(db.String(50), nullable=True)
    name_id = db.Column(db.String(100), nullable=False)
    name_en = db.Column(db.String(100), nullable=False)
    level_id = db.Column(db.String(50), nullable=False)
    level_en = db.Column(db.String(50), nullable=False)


class Achievement(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    type = db.Column(db.String(50), nullable=False)
    text_id = db.Column(db.String(200), nullable=False)
    text_en = db.Column(db.String(200), nullable=False)
    subtext_id = db.Column(db.String(200), nullable=False)
    subtext_en = db.Column(db.String(200), nullable=False)


class NotePost(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    slug = db.Column(db.String(120), unique=True, nullable=False, index=True)
    category = db.Column(db.String(50), nullable=False, default="Engineering")
    title_id = db.Column(db.String(160), nullable=False)
    title_en = db.Column(db.String(160), nullable=False)
    summary_id = db.Column(db.String(320), nullable=False)
    summary_en = db.Column(db.String(320), nullable=False)
    content_id = db.Column(db.Text, nullable=False)
    content_en = db.Column(db.Text, nullable=False)
    is_published = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=jakarta_now)
    updated_at = db.Column(db.DateTime, nullable=False, default=jakarta_now, onupdate=jakarta_now)


# =========================================================================
# DATABASE TERPISAH (admin.db & contact.db)
# =========================================================================
class AdminUser(UserMixin, db.Model):
    __bind_key__ = "admin_db"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)


class ContactMessage(db.Model):
    __bind_key__ = "contact_db"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(100), nullable=False)
    subject = db.Column(db.String(150), nullable=False)
    message = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False)


class PageView(db.Model):
    __bind_key__ = "admin_db"
    id = db.Column(db.Integer, primary_key=True)
    page_url = db.Column(db.String(100), nullable=False)
    user_agent = db.Column(db.String(255))
    ip_address = db.Column(db.String(50))
    location = db.Column(db.String(100), default="Unknown")
    timestamp = db.Column(db.DateTime, default=jakarta_now)


class ClickLog(db.Model):
    __bind_key__ = "admin_db"
    id = db.Column(db.Integer, primary_key=True)
    button_name = db.Column(db.String(50), nullable=False)
    timestamp = db.Column(db.DateTime, default=jakarta_now)


class RateLimitEvent(db.Model):
    __bind_key__ = "admin_db"
    id = db.Column(db.Integer, primary_key=True)
    bucket = db.Column(db.String(64), nullable=False, index=True)
    identifier = db.Column(db.String(120), nullable=False, index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=jakarta_now, index=True)


# =========================================================================
# DATABASE SHOWCASE TERPISAH (showcase.db)
# =========================================================================
class ProductionGallery(db.Model):
    __bind_key__ = "showcase_db"
    id = db.Column(db.Integer, primary_key=True)
    title_id = db.Column(db.String(100), nullable=False)
    title_en = db.Column(db.String(100), nullable=False)
    category_id = db.Column(db.String(50), nullable=False)
    category_en = db.Column(db.String(50), nullable=False)
    image_filename = db.Column(db.String(100), nullable=False)
    description_id = db.Column(db.Text, nullable=False)
    description_en = db.Column(db.Text, nullable=False)


class WebProject(db.Model):
    __bind_key__ = "showcase_db"
    id = db.Column(db.Integer, primary_key=True)
    slug = db.Column(db.String(120), nullable=True, index=True)
    title = db.Column(db.String(100), nullable=False)
    category = db.Column(db.String(50), default="Web App")
    is_featured = db.Column(db.Boolean, default=False)
    image_filename = db.Column(db.String(100), nullable=False)
    tech_stack = db.Column(db.String(200), nullable=False)
    challenge_id = db.Column(db.Text, nullable=False)
    challenge_en = db.Column(db.Text, nullable=False)
    solution_id = db.Column(db.Text, nullable=True)
    solution_en = db.Column(db.Text, nullable=True)
    impact_id = db.Column(db.Text, nullable=True)
    impact_en = db.Column(db.Text, nullable=True)
    live_url = db.Column(db.String(200), nullable=True)
    github_url = db.Column(db.String(200), nullable=True)


def generate_unique_slug(model_cls, base_text, exclude_id=None):
    base = slugify(base_text, fallback="item")
    candidate = base
    suffix = 2
    with db.session.no_autoflush:
        while True:
            q = model_cls.query.filter_by(slug=candidate)
            if exclude_id is not None:
                q = q.filter(model_cls.id != exclude_id)
            if not q.first():
                return candidate
            candidate = f"{base[:100]}-{suffix}"
            suffix += 1


def run_startup_migrations():
    """Auto-migrasi aman tanpa menghapus data lama + tambah index performa."""
    try:
        db.create_all()
    except Exception as exc:
        app.logger.warning("Inisialisasi tabel dilewati: %s", exc)

    try:
        showcase_db_path = os.path.join(INSTANCE_DIR, "showcase.db")
        if os.path.exists(showcase_db_path):
            conn = sqlite3.connect(showcase_db_path)
            cursor = conn.cursor()
            cursor.execute("PRAGMA table_info(web_project)")
            columns = [col[1] for col in cursor.fetchall()]
            if columns:
                new_cols = [
                    ("category", "VARCHAR(50) DEFAULT 'Web App'"),
                    ("is_featured", "BOOLEAN DEFAULT 0"),
                    ("slug", "VARCHAR(120)"),
                    ("solution_id", "TEXT"),
                    ("solution_en", "TEXT"),
                    ("impact_id", "TEXT"),
                    ("impact_en", "TEXT"),
                ]
                for col_name, col_def in new_cols:
                    if col_name not in columns:
                        cursor.execute(f"ALTER TABLE web_project ADD COLUMN {col_name} {col_def}")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_webproject_slug ON web_project (slug)")
            conn.commit()
            conn.close()
    except Exception as exc:
        app.logger.warning("Migrasi showcase.db dilewati: %s", exc)

    # Backfill slug unik untuk proyek lama yang belum punya slug
    try:
        missing_slug_projects = WebProject.query.filter(
            (WebProject.slug.is_(None)) | (WebProject.slug == "")
        ).all()
        if missing_slug_projects:
            for proj in missing_slug_projects:
                proj.slug = generate_unique_slug(WebProject, proj.title, exclude_id=proj.id)
            db.session.commit()
    except Exception as exc:
        db.session.rollback()
        app.logger.warning("Backfill slug proyek dilewati: %s", exc)

    try:
        admin_db_path = os.path.join(INSTANCE_DIR, "admin.db")
        if os.path.exists(admin_db_path):
            conn = sqlite3.connect(admin_db_path)
            cursor = conn.cursor()
            cursor.execute(
                "CREATE INDEX IF NOT EXISTS idx_pageview_lookup "
                "ON page_view (ip_address, page_url, timestamp)"
            )
            cursor.execute(
                "CREATE INDEX IF NOT EXISTS idx_pageview_timestamp "
                "ON page_view (timestamp DESC)"
            )
            cursor.execute(
                "CREATE INDEX IF NOT EXISTS idx_ratelimit_lookup "
                "ON rate_limit_event (bucket, identifier, created_at)"
            )
            conn.commit()
            conn.close()
    except Exception as exc:
        app.logger.warning("Migrasi index admin.db dilewati: %s", exc)


with app.app_context():
    run_startup_migrations()

# ================= KONFIGURASI FLASK-LOGIN =================
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "admin_login"
login_manager.session_protection = "strong"


@login_manager.user_loader
def load_user(user_id):
    try:
        return db.session.get(AdminUser, int(user_id))
    except (TypeError, ValueError):
        return None


# ================= CSRF PROTECTION & SECURITY HEADERS =================
def generate_csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


app.jinja_env.globals["csrf_token"] = generate_csrf_token


def asset_version(filename):
    """Cache-busting otomatis berbasis mtime agar browser tidak memakai CSS/JS lama dari cache 30d Nginx."""
    try:
        return int(os.path.getmtime(os.path.join(BASE_DIR, "static", filename)))
    except OSError:
        return 1


app.jinja_env.globals["asset_version"] = asset_version


def is_json_preferred():
    if request.path.startswith("/api/"):
        return True
    if request.is_json or request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return True
    accept = request.headers.get("Accept", "")
    return "application/json" in accept and "text/html" not in accept


@app.before_request
def enforce_csrf_protection():
    if not app.config.get("CSRF_ENABLED", True):
        return
    if request.method not in {"POST", "PUT", "PATCH", "DELETE"}:
        return
    if request.path == "/api/track-click":
        return

    expected = session.get("_csrf_token")
    provided = request.headers.get("X-CSRFToken") or request.form.get("csrf_token")
    if not expected or not provided or not hmac.compare_digest(str(expected), str(provided)):
        if request.path == "/admin/login":
            flash("Sesi keamanan (CSRF) tidak valid atau kedaluwarsa. Silakan coba lagi.", "error")
            return redirect(url_for("admin_login"))
        return (
            jsonify(
                {
                    "status": "error",
                    "message": "Token keamanan (CSRF) tidak valid. Muat ulang halaman dan coba lagi.",
                }
            ),
            403,
        )


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Permissions-Policy",
        "geolocation=(), payment=(), usb=(), camera=(), microphone=()",
    )
    csp = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://challenges.cloudflare.com; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdnjs.cloudflare.com https://cdn.jsdelivr.net; "
        "font-src 'self' data: https://fonts.gstatic.com https://cdnjs.cloudflare.com; "
        "img-src 'self' data: https:; "
        "connect-src 'self' https://challenges.cloudflare.com; "
        "frame-src https: http: https://challenges.cloudflare.com; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self';"
    )
    response.headers.setdefault("Content-Security-Policy", csp)

    if request.is_secure:
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )

    if request.path.startswith("/admin"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"

    return response


# ================= RATE LIMITING (CROSS-WORKER SQLITE) =================
def get_client_ip():
    """Ekstrak dan validasi IP klien secara aman (anti header spoofing / SSRF)."""
    candidates = []
    cf_ip = request.headers.get("CF-Connecting-IP")
    if cf_ip:
        candidates.append(cf_ip.strip())
    if request.remote_addr:
        candidates.append(request.remote_addr.strip())

    for raw_ip in candidates:
        first_part = raw_ip.split(",")[0].strip()
        try:
            return str(ipaddress.ip_address(first_part))
        except ValueError:
            continue
    return "0.0.0.0"


def is_rate_limited(bucket, identifier, limit, window_seconds):
    cutoff = jakarta_now() - timedelta(seconds=window_seconds)
    try:
        count = RateLimitEvent.query.filter(
            RateLimitEvent.bucket == bucket,
            RateLimitEvent.identifier == identifier,
            RateLimitEvent.created_at >= cutoff,
        ).count()
        return count >= limit
    except Exception:
        db.session.rollback()
        return False


def record_rate_limit(bucket, identifier):
    try:
        now = jakarta_now()
        db.session.add(RateLimitEvent(bucket=bucket, identifier=identifier, created_at=now))
        # Bersihkan log rate-limit lama (>24 jam) secara ringan
        old_cutoff = now - timedelta(hours=24)
        RateLimitEvent.query.filter(RateLimitEvent.created_at < old_cutoff).delete()
        db.session.commit()
    except Exception:
        db.session.rollback()


def clear_rate_limit(bucket, identifier):
    try:
        RateLimitEvent.query.filter(
            RateLimitEvent.bucket == bucket, RateLimitEvent.identifier == identifier
        ).delete()
        db.session.commit()
    except Exception:
        db.session.rollback()


# ================= SINKRONISASI GEOLOCATION & ANTI-BOT =================
IP_LOCATION_CACHE = OrderedDict()
IP_CACHE_MAX_SIZE = 1000

BOT_KEYWORDS = (
    "bot",
    "crawler",
    "spider",
    "slurp",
    "curl",
    "wget",
    "python",
    "requests",
    "scrapy",
    "httpx",
    "aiohttp",
    "headless",
    "puppeteer",
    "playwright",
    "selenium",
    "lighthouse",
    "uptime",
    "pingdom",
    "ahrefs",
    "semrush",
    "bytespider",
    "gptbot",
    "claudebot",
    "yandex",
    "baidu",
    "go-http-client",
    "cohere-ai",
    "zgrab",
    "censys",
    "masscan",
    "nikto",
    "sqlmap",
    "nmap",
    "scanner",
    "libwww",
    "java/",
    "okhttp",
    "apache-httpclient",
    "node-fetch",
    "axios",
    "undici",
    "petalbot",
    "mj12bot",
    "dotbot",
    "meta-externalagent",
)


def is_bot_request(user_agent_str):
    if not user_agent_str or len(user_agent_str.strip()) < 15:
        return True
    ua_lower = user_agent_str.lower()
    return any(keyword in ua_lower for keyword in BOT_KEYWORDS)


def _cache_ip_location(ip_str, location):
    IP_LOCATION_CACHE[ip_str] = location
    IP_LOCATION_CACHE.move_to_end(ip_str)
    while len(IP_LOCATION_CACHE) > IP_CACHE_MAX_SIZE:
        IP_LOCATION_CACHE.popitem(last=False)


def get_visitor_location(ip_address):
    try:
        ip_obj = ipaddress.ip_address(ip_address)
    except ValueError:
        return "Invalid IP"

    if (
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_link_local
    ):
        return "Localhost / Private Network"

    ip_str = str(ip_obj)
    if ip_str in IP_LOCATION_CACHE:
        IP_LOCATION_CACHE.move_to_end(ip_str)
        return IP_LOCATION_CACHE[ip_str]

    existing_view = PageView.query.filter_by(ip_address=ip_str).first()
    if (
        existing_view
        and existing_view.location
        and existing_view.location not in {"Unknown", "Unknown Location"}
    ):
        _cache_ip_location(ip_str, existing_view.location)
        return existing_view.location

    if not app.config.get("GEOLOCATION_ENABLED", True):
        return "Unknown Location"

    # Prioritas 1: Header Cloudflare gratis (0 latency, tanpa outbound HTTP)
    cf_country = clean_text(request.headers.get("CF-IPCountry") or "", max_len=10)
    cf_city = clean_text(request.headers.get("CF-IPCity") or "", max_len=45)
    if cf_country and cf_country not in {"XX", "T1"}:
        loc = f"{cf_city}, {cf_country}" if cf_city else cf_country
        _cache_ip_location(ip_str, loc)
        return loc

    # Prioritas 2: Fallback multi-provider (tahan jika ipapi.co terkena limit 429)
    headers = {"User-Agent": "Mozilla/5.0"}
    providers = [
        (f"https://ipwho.is/{ip_str}", "ipwhois"),
        (f"http://ip-api.com/json/{ip_str}?fields=status,country,city", "ipapi_com"),
        (f"https://ipapi.co/{ip_str}/json/", "ipapi_co"),
    ]
    for url, kind in providers:
        try:
            response = requests.get(url, headers=headers, timeout=1.5)
            if response.status_code != 200:
                continue
            data = response.json()
            if kind == "ipwhois":
                if not data.get("success"):
                    continue
                city = data.get("city")
                country = data.get("country")
            elif kind == "ipapi_com":
                if data.get("status") != "success":
                    continue
                city = data.get("city")
                country = data.get("country")
            else:
                if data.get("error"):
                    continue
                city = data.get("city")
                country = data.get("country_name")

            if city or country:
                safe_city = clean_text(city or "Unknown City", max_len=45) or "Unknown City"
                safe_country = clean_text(country or "Unknown Country", max_len=45) or "Unknown Country"
                loc = f"{safe_city}, {safe_country}"
                _cache_ip_location(ip_str, loc)
                return loc
        except Exception:
            continue

    return "Unknown Location"


@app.before_request
def track_page_view():
    if request.method != "GET":
        return

    if request.path not in ALLOWED_PUBLIC_PATHS:
        return

    ua_string = request.headers.get("User-Agent", "")
    if is_bot_request(ua_string):
        return

    try:
        ip_address = get_client_ip()
        five_mins_ago = jakarta_now() - timedelta(minutes=5)
        recent_duplicate = PageView.query.filter(
            PageView.ip_address == ip_address,
            PageView.page_url == request.path,
            PageView.timestamp >= five_mins_ago,
        ).first()

        if recent_duplicate:
            return

        location = get_visitor_location(ip_address)
        view = PageView(
            page_url=request.path,
            user_agent=ua_string[:255],
            ip_address=ip_address,
            location=location,
        )
        db.session.add(view)
        db.session.commit()
    except Exception:
        db.session.rollback()


# ================= EMAIL NOTIFIKASI MENGGUNAKAN SENDGRID API =================
def send_email_notification(name, email, subject, message):
    api_key = (os.getenv("SENDGRID_API_KEY") or "").strip()
    sender_email = (os.getenv("SENDER_EMAIL") or "").strip()
    receiver_email = (os.getenv("RECEIVER_EMAIL") or sender_email or "danielsetiawan22@gmail.com").strip()

    if not api_key or not sender_email:
        app.logger.info("SENDGRID_API_KEY atau SENDER_EMAIL belum diset; notifikasi email dilewati.")
        return False

    safe_subject = re.sub(r"[\r\n]+", " ", subject).strip()[:150]
    safe_name = re.sub(r"[\r\n]+", " ", name).strip()[:100]
    safe_email = re.sub(r"[\r\n]+", " ", email).strip()[:100]

    email_content = (
        "Anda menerima pesan baru dari kontak portofolio:\n\n"
        f"Nama Pengirim: {safe_name}\n"
        f"Email Pengirim: {safe_email}\n"
        f"Subjek: {safe_subject}\n\n"
        f"Isi Pesan:\n{message}"
    )

    try:
        resp = requests.post(
            "https://api.sendgrid.com/v3/mail/send",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json={
                "personalizations": [{"to": [{"email": receiver_email}]}],
                "from": {"email": sender_email, "name": "Portfolio Notification"},
                "reply_to": {"email": safe_email, "name": safe_name},
                "subject": f"[PORTFOLIO INBOX] {safe_subject}",
                "content": [{"type": "text/plain", "value": email_content}],
            },
            timeout=5,
        )
        app.logger.info("Notifikasi email terkirim via SendGrid REST! Status: %s", resp.status_code)
        return 200 <= resp.status_code < 300
    except Exception:
        app.logger.exception("Gagal mengirim notifikasi email via SendGrid.")
        return False


# ================= ERROR HANDLERS AMAN (ANTI ERROR LEAK) =================
@app.errorhandler(400)
def handle_400(err):
    if is_json_preferred():
        return jsonify({"status": "error", "message": "Permintaan tidak valid."}), 400
    return "400 Bad Request", 400


@app.errorhandler(403)
def handle_403(err):
    if is_json_preferred():
        return jsonify({"status": "error", "message": "Akses ditolak."}), 403
    return "403 Forbidden", 403


@app.errorhandler(404)
def handle_404(err):
    if is_json_preferred():
        return jsonify({"status": "error", "message": "Data atau halaman tidak ditemukan."}), 404
    return (
        "<!doctype html><html lang='id'><head><meta charset='utf-8'><title>404 Not Found</title></head>"
        "<body style='font-family:system-ui;background:#0b0f19;color:#e2e8f0;display:flex;align-items:center;"
        "justify-content:center;min-height:100vh;text-align:center'><div><h1>404</h1>"
        "<p>Halaman tidak ditemukan.</p><a href='/' style='color:#818cf8'>Kembali ke Beranda</a></div></body></html>",
        404,
    )


@app.errorhandler(413)
def handle_413(err):
    return jsonify({"status": "error", "message": "Ukuran file terlalu besar (maksimal 5 MB)."}), 413


@app.errorhandler(429)
def handle_429(err):
    return (
        jsonify(
            {
                "status": "error",
                "message": "Terlalu banyak permintaan. Silakan coba lagi beberapa menit lagi.",
            }
        ),
        429,
    )


@app.errorhandler(500)
def handle_500(err):
    app.logger.exception("Unhandled server error: %s", err)
    if is_json_preferred():
        return jsonify({"status": "error", "message": "Terjadi kesalahan internal server."}), 500
    return "500 Internal Server Error", 500


# ================= ROUTE LOGIN & SECURITY ADMIN =================
@app.route("/admin")
def admin_index():
    if current_user.is_authenticated:
        return redirect(url_for("admin_dashboard"))
    return redirect(url_for("admin_login"))


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if current_user.is_authenticated:
        return redirect(url_for("admin_dashboard"))

    if request.method == "POST":
        client_ip = get_client_ip()
        username = clean_text(request.form.get("username"), max_len=50)
        password = request.form.get("password") or ""

        if is_rate_limited("admin_login_ip", client_ip, limit=5, window_seconds=900) or (
            username and is_rate_limited("admin_login_user", username.lower(), limit=5, window_seconds=900)
        ):
            flash("Terlalu banyak percobaan login gagal. Coba lagi dalam 15 menit.", "error")
            return render_template("admin_login.html"), 429

        if not username or not password:
            flash("Username dan password wajib diisi!", "error")
            return render_template("admin_login.html"), 400

        admin = AdminUser.query.filter_by(username=username).first()
        # Selalu jalankan hash check agar waktu respons konsisten (anti timing enumeration)
        password_ok = check_password_hash(
            admin.password_hash if admin else DUMMY_PASSWORD_HASH,
            password,
        )

        if admin and password_ok:
            clear_rate_limit("admin_login_ip", client_ip)
            clear_rate_limit("admin_login_user", username.lower())
            session.clear()
            session.permanent = True
            generate_csrf_token()
            login_user(admin)
            return redirect(url_for("admin_dashboard"))

        record_rate_limit("admin_login_ip", client_ip)
        record_rate_limit("admin_login_user", username.lower())
        flash("Username atau password salah!", "error")
        return render_template("admin_login.html"), 401

    return render_template("admin_login.html")


@app.route("/api/track-click", methods=["POST"])
def track_click():
    ua_string = request.headers.get("User-Agent", "")
    if is_bot_request(ua_string):
        return jsonify({"status": "error", "message": "Ignored"}), 403

    client_ip = get_client_ip()
    if is_rate_limited("track_click", client_ip, limit=20, window_seconds=60):
        return jsonify({"status": "error", "message": "Rate limit exceeded"}), 429

    data = request.get_json(silent=True) or {}
    button = data.get("button")

    if isinstance(button, str) and button in ALLOWED_CLICK_BUTTONS:
        try:
            record_rate_limit("track_click", client_ip)
            log = ClickLog(button_name=button)
            db.session.add(log)
            db.session.commit()
            return jsonify({"status": "success"}), 200
        except Exception:
            db.session.rollback()
            return jsonify({"status": "error"}), 500
    return jsonify({"status": "error"}), 400


@app.route("/admin/dashboard")
@login_required
def admin_dashboard():
    messages = ContactMessage.query.order_by(ContactMessage.created_at.desc()).all()
    total_views = PageView.query.count()
    recent_views = PageView.query.order_by(PageView.timestamp.desc()).limit(50).all()

    click_stats = (
        ClickLog.query.with_entities(ClickLog.button_name, func.count(ClickLog.id))
        .group_by(ClickLog.button_name)
        .all()
    )
    clicks_data = {item[0]: item[1] for item in click_stats}

    # Agregasi langsung di SQL pada bind admin_db (tidak lagi memuat 150rb+ baris ke RAM!)
    ua_lower = func.lower(func.coalesce(PageView.user_agent, ""))
    is_mobile_expr = (
        ua_lower.like("%mobile%") | ua_lower.like("%android%") | ua_lower.like("%iphone%")
    )
    mobile_count = (
        PageView.query.with_entities(
            func.coalesce(func.sum(case((is_mobile_expr, 1), else_=0)), 0)
        ).scalar()
        or 0
    )
    device_data = {
        "Mobile": int(mobile_count),
        "Desktop": max(0, int(total_views) - int(mobile_count)),
    }

    junk_views_count = PageView.query.filter(
        ~PageView.page_url.in_(ALLOWED_PUBLIC_PATHS)
    ).count()

    has_weak_default_password = check_password_hash(current_user.password_hash, "admin")

    profile = ProfileSection.query.first()
    experiences = Experience.query.order_by(
        Experience.end_date.is_(None).desc(), Experience.start_date.desc()
    ).all()
    skills = Skill.query.order_by(Skill.id.desc()).all()
    achievements = Achievement.query.order_by(Achievement.id.desc()).all()

    gallery_items = ProductionGallery.query.order_by(ProductionGallery.id.desc()).all()
    web_projects = WebProject.query.order_by(WebProject.id.desc()).all()
    notes_list = NotePost.query.order_by(NotePost.created_at.desc()).all()

    return render_template(
        "admin_dashboard.html",
        messages=messages,
        total_views=total_views,
        recent_views=recent_views,
        clicks_data=clicks_data,
        device_data=device_data,
        junk_views_count=junk_views_count,
        has_weak_default_password=has_weak_default_password,
        profile=profile,
        experiences=experiences,
        skills=skills,
        achievements=achievements,
        gallery=gallery_items,
        projects=web_projects,
        notes=notes_list,
    )


@app.route("/admin/export-json", methods=["GET"])
@login_required
def export_cms_json():
    """Ekspor seluruh data konten CMS (tanpa hash password & IP pengunjung) dalam format JSON."""
    import json

    profile = ProfileSection.query.first()
    payload = {
        "exported_at": jakarta_now().isoformat(),
        "site": "danielsetiawan.com",
        "profile": {"bio_id": profile.bio_id, "bio_en": profile.bio_en} if profile else None,
        "experiences": [
            {
                "id": e.id,
                "company": e.company,
                "title_id": e.title_id,
                "title_en": e.title_en,
                "start_date": e.start_date.isoformat() if e.start_date else None,
                "end_date": e.end_date.isoformat() if e.end_date else None,
                "description_id": e.description_id,
                "description_en": e.description_en,
                "tech_stack": e.tech_stack,
            }
            for e in Experience.query.order_by(Experience.start_date.desc()).all()
        ],
        "skills": [
            {
                "id": s.id,
                "category": s.category,
                "name_id": s.name_id,
                "name_en": s.name_en,
                "level_id": s.level_id,
                "level_en": s.level_en,
            }
            for s in Skill.query.order_by(Skill.id.asc()).all()
        ],
        "achievements": [
            {
                "id": a.id,
                "type": a.type,
                "text_id": a.text_id,
                "text_en": a.text_en,
                "subtext_id": a.subtext_id,
                "subtext_en": a.subtext_en,
            }
            for a in Achievement.query.order_by(Achievement.id.asc()).all()
        ],
        "web_projects": [
            {
                "id": p.id,
                "slug": p.slug,
                "title": p.title,
                "category": p.category,
                "is_featured": bool(p.is_featured),
                "image_filename": p.image_filename,
                "tech_stack": p.tech_stack,
                "challenge_id": p.challenge_id,
                "challenge_en": p.challenge_en,
                "solution_id": p.solution_id,
                "solution_en": p.solution_en,
                "impact_id": p.impact_id,
                "impact_en": p.impact_en,
                "live_url": p.live_url,
                "github_url": p.github_url,
            }
            for p in WebProject.query.order_by(WebProject.id.asc()).all()
        ],
        "production_gallery": [
            {
                "id": g.id,
                "title_id": g.title_id,
                "title_en": g.title_en,
                "category_id": g.category_id,
                "category_en": g.category_en,
                "image_filename": g.image_filename,
                "description_id": g.description_id,
                "description_en": g.description_en,
            }
            for g in ProductionGallery.query.order_by(ProductionGallery.id.asc()).all()
        ],
        "notes": [
            {
                "id": n.id,
                "slug": n.slug,
                "category": n.category,
                "title_id": n.title_id,
                "title_en": n.title_en,
                "summary_id": n.summary_id,
                "summary_en": n.summary_en,
                "content_id": n.content_id,
                "content_en": n.content_en,
                "is_published": bool(n.is_published),
                "created_at": n.created_at.isoformat() if n.created_at else None,
            }
            for n in NotePost.query.order_by(NotePost.created_at.desc()).all()
        ],
    }

    filename = f"danielsetiawan-cms-backup-{jakarta_now().strftime('%Y%m%d-%H%M')}.json"
    return Response(
        json.dumps(payload, indent=2, ensure_ascii=False),
        mimetype="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.route("/admin/change-password", methods=["POST"])
@login_required
def change_admin_password():
    current_pw = request.form.get("current_password") or ""
    new_pw = request.form.get("new_password") or ""
    confirm_pw = request.form.get("confirm_password") or ""

    if not check_password_hash(current_user.password_hash, current_pw):
        return jsonify({"status": "error", "message": "Password saat ini salah."}), 400

    if new_pw != confirm_pw:
        return jsonify({"status": "error", "message": "Konfirmasi password baru tidak cocok."}), 400

    is_strong, err_msg = validate_password_strength(new_pw)
    if not is_strong:
        return jsonify({"status": "error", "message": err_msg}), 400

    if check_password_hash(current_user.password_hash, new_pw):
        return (
            jsonify({"status": "error", "message": "Password baru tidak boleh sama dengan password lama."}),
            400,
        )

    try:
        current_user.password_hash = generate_password_hash(new_pw)
        db.session.commit()
        return jsonify({"status": "success", "message": "Password admin berhasil diperbarui!"}), 200
    except Exception:
        db.session.rollback()
        app.logger.exception("Gagal memperbarui password admin.")
        return jsonify({"status": "error", "message": "Gagal memperbarui password."}), 500


@app.route("/admin/analytics/cleanup", methods=["POST"])
@login_required
def cleanup_analytics_logs():
    """Hapus log kunjungan sampah (scanner /.env, wp-content, bot) dan rapikan admin.db."""
    try:
        deleted_paths = PageView.query.filter(
            ~PageView.page_url.in_(ALLOWED_PUBLIC_PATHS)
        ).delete(synchronize_session=False)
        deleted_empty_ua = PageView.query.filter(
            (PageView.user_agent.is_(None)) | (func.length(func.trim(PageView.user_agent)) < 15)
        ).delete(synchronize_session=False)
        db.session.commit()

        admin_db_path = os.path.join(INSTANCE_DIR, "admin.db")
        if os.path.exists(admin_db_path):
            conn = sqlite3.connect(admin_db_path)
            conn.execute("VACUUM")
            conn.close()

        total_deleted = int(deleted_paths) + int(deleted_empty_ua)
        return (
            jsonify(
                {
                    "status": "success",
                    "message": f"Berhasil membersihkan {total_deleted:,} log bot/scanner & merapikan database.",
                }
            ),
            200,
        )
    except Exception:
        db.session.rollback()
        app.logger.exception("Gagal membersihkan log analytics.")
        return jsonify({"status": "error", "message": "Gagal membersihkan log analytics."}), 500


@app.route("/admin/message/delete/<int:id>", methods=["POST"])
@login_required
def delete_message(id):
    return _delete_record(ContactMessage, id, "Pesan berhasil dihapus.")


@app.route("/admin/logout", methods=["POST"])
@login_required
def admin_logout():
    logout_user()
    session.clear()
    return redirect(url_for("admin_login"))


# Redirect rute CMS lama yang duplikat ke dashboard terpadu
@app.route("/admin/edit-content")
@login_required
def admin_edit_content():
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/edit-showcase")
@login_required
def admin_edit_showcase():
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/get-data/<string:type>/<int:id>", methods=["GET"])
@login_required
def admin_get_data(type, id):
    if type == "experience":
        exp = db.session.get(Experience, id) or abort(404)
        return jsonify(
            {
                "id": exp.id,
                "company": exp.company,
                "tech_stack": exp.tech_stack,
                "title_id": exp.title_id,
                "title_en": exp.title_en,
                "description_id": exp.description_id,
                "description_en": exp.description_en,
                "start_date": exp.start_date.strftime("%Y-%m-%d") if exp.start_date else "",
                "end_date": exp.end_date.strftime("%Y-%m-%d") if exp.end_date else "",
            }
        )

    if type == "skill":
        sk = db.session.get(Skill, id) or abort(404)
        return jsonify(
            {
                "id": sk.id,
                "category": sk.category,
                "name_id": sk.name_id,
                "name_en": sk.name_en,
                "level_id": sk.level_id,
                "level_en": sk.level_en,
            }
        )

    if type == "achievement":
        ac = db.session.get(Achievement, id) or abort(404)
        return jsonify(
            {
                "id": ac.id,
                "type": ac.type,
                "text_id": ac.text_id,
                "text_en": ac.text_en,
                "subtext_id": ac.subtext_id,
                "subtext_en": ac.subtext_en,
            }
        )

    if type == "production":
        prod = db.session.get(ProductionGallery, id) or abort(404)
        return jsonify(
            {
                "id": prod.id,
                "title_id": prod.title_id,
                "title_en": prod.title_en,
                "category_id": prod.category_id,
                "category_en": prod.category_en,
                "description_id": prod.description_id,
                "description_en": prod.description_en,
                "image_filename": prod.image_filename,
            }
        )

    if type == "web":
        web = db.session.get(WebProject, id) or abort(404)
        return jsonify(
            {
                "id": web.id,
                "slug": web.slug or "",
                "title": web.title,
                "category": web.category or "Web App",
                "is_featured": bool(web.is_featured),
                "tech_stack": web.tech_stack,
                "challenge_id": web.challenge_id,
                "challenge_en": web.challenge_en,
                "solution_id": web.solution_id or "",
                "solution_en": web.solution_en or "",
                "impact_id": web.impact_id or "",
                "impact_en": web.impact_en or "",
                "live_url": web.live_url or "",
                "github_url": web.github_url or "",
                "image_filename": web.image_filename,
            }
        )

    if type == "note":
        note = db.session.get(NotePost, id) or abort(404)
        return jsonify(
            {
                "id": note.id,
                "slug": note.slug,
                "category": note.category,
                "title_id": note.title_id,
                "title_en": note.title_en,
                "summary_id": note.summary_id,
                "summary_en": note.summary_en,
                "content_id": note.content_id,
                "content_en": note.content_en,
                "is_published": bool(note.is_published),
            }
        )

    return jsonify({"status": "error", "message": "Tipe data tidak valid."}), 400


@app.route("/admin/skill/save", methods=["POST"])
@login_required
def save_skill():
    try:
        skill, err_resp = _load_or_new(Skill, request.form.get("id"), "keahlian")
        if err_resp:
            return err_resp

        category = clean_text(request.form.get("category"), max_len=50)
        name_id = clean_text(request.form.get("name_id"), max_len=100)
        name_en = clean_text(request.form.get("name_en"), max_len=100)
        level_id = clean_text(request.form.get("level_id"), max_len=50)
        level_en = clean_text(request.form.get("level_en"), max_len=50)

        if any(v is None for v in (category, name_id, name_en, level_id, level_en)):
            return jsonify({"status": "error", "message": "Input melebihi panjang maksimal."}), 400
        if not all([category, name_id, level_id, level_en]):
            return jsonify({"status": "error", "message": "Semua kolom wajib diisi."}), 400

        skill.category = category
        skill.name_id = name_id
        skill.name_en = name_en or name_id
        skill.level_id = level_id
        skill.level_en = level_en

        db.session.commit()
        return jsonify({"status": "success", "message": "Keahlian berhasil disimpan!"}), 200
    except HTTPException:
        raise
    except Exception:
        db.session.rollback()
        app.logger.exception("Gagal menyimpan keahlian.")
        return jsonify({"status": "error", "message": "Gagal menyimpan keahlian."}), 500


@app.route("/admin/achievement/save", methods=["POST"])
@login_required
def save_achievement():
    try:
        ach, err_resp = _load_or_new(Achievement, request.form.get("id"), "prestasi")
        if err_resp:
            return err_resp

        ach_type = clean_text(request.form.get("type"), max_len=50)
        text_id = clean_text(request.form.get("text_id"), max_len=200)
        text_en = clean_text(request.form.get("text_en"), max_len=200)
        subtext_id = clean_text(request.form.get("subtext_id"), max_len=200)
        subtext_en = clean_text(request.form.get("subtext_en"), max_len=200)

        if any(v is None for v in (ach_type, text_id, text_en, subtext_id, subtext_en)):
            return jsonify({"status": "error", "message": "Input melebihi panjang maksimal."}), 400
        if not all([ach_type, text_id, text_en, subtext_id, subtext_en]):
            return jsonify({"status": "error", "message": "Semua kolom wajib diisi."}), 400
        if ach_type not in ALLOWED_ACHIEVEMENT_TYPES:
            return (
                jsonify(
                    {
                        "status": "error",
                        "message": "Tipe harus salah satu dari: org, award, pub, cert.",
                    }
                ),
                400,
            )

        ach.type = ach_type
        ach.text_id = text_id
        ach.text_en = text_en
        ach.subtext_id = subtext_id
        ach.subtext_en = subtext_en

        db.session.commit()
        return jsonify({"status": "success", "message": "Prestasi/Organisasi berhasil disimpan!"}), 200
    except HTTPException:
        raise
    except Exception:
        db.session.rollback()
        app.logger.exception("Gagal menyimpan prestasi.")
        return jsonify({"status": "error", "message": "Gagal menyimpan prestasi."}), 500


@app.route("/admin/update-bio", methods=["POST"])
@app.route("/admin/profile/save", methods=["POST"])
@login_required
def update_bio():
    try:
        bio_id = clean_text(request.form.get("bio_id"), max_len=2000, allow_newlines=True)
        bio_en = clean_text(request.form.get("bio_en"), max_len=2000, allow_newlines=True)
        if bio_id is None or bio_en is None:
            return jsonify({"status": "error", "message": "Bio melebihi panjang maksimal (2000 karakter)."}), 400
        if not bio_id or not bio_en:
            return jsonify({"status": "error", "message": "Bio Bahasa Indonesia dan Inggris wajib diisi."}), 400

        profile = ProfileSection.query.first()
        if not profile:
            profile = ProfileSection()
            db.session.add(profile)

        profile.bio_id = bio_id
        profile.bio_en = bio_en
        db.session.commit()
        return jsonify({"status": "success", "message": "Bio berhasil diperbarui!"}), 200
    except HTTPException:
        raise
    except Exception:
        db.session.rollback()
        app.logger.exception("Gagal memperbarui bio.")
        return jsonify({"status": "error", "message": "Gagal memperbarui bio."}), 500


def parse_date_flexible(date_str):
    if not date_str:
        return None
    for fmt in ("%Y-%m-%d", "%d/%m/%Y", "%m/%d/%Y", "%Y/%m/%d", "%d-%m-%Y"):
        try:
            return datetime.strptime(date_str.strip(), fmt).date()
        except ValueError:
            continue
    return None


@app.route("/admin/experience/save", methods=["POST"])
@login_required
def save_experience():
    try:
        exp, err_resp = _load_or_new(Experience, request.form.get("id"), "pengalaman kerja")
        if err_resp:
            return err_resp

        title_id = clean_text(request.form.get("title_id"), max_len=100)
        title_en = clean_text(request.form.get("title_en"), max_len=100)
        company = clean_text(request.form.get("company"), max_len=100)
        description_id = clean_text(request.form.get("description_id"), max_len=4000, allow_newlines=True)
        description_en = clean_text(request.form.get("description_en"), max_len=4000, allow_newlines=True)
        tech_stack = clean_text(request.form.get("tech_stack"), max_len=200)
        start_date_str = (request.form.get("start_date") or "").strip()
        end_date_str = (request.form.get("end_date") or "").strip()

        if any(
            v is None
            for v in (title_id, title_en, company, description_id, description_en, tech_stack)
        ):
            return jsonify({"status": "error", "message": "Input melebihi panjang maksimal."}), 400
        if not all([title_id, title_en, company, description_id, description_en, tech_stack, start_date_str]):
            return jsonify({"status": "error", "message": "Semua kolom wajib diisi."}), 400

        start_date = parse_date_flexible(start_date_str)
        if not start_date:
            return jsonify({"status": "error", "message": "Format tanggal mulai tidak valid."}), 400

        end_date = None
        if end_date_str:
            end_date = parse_date_flexible(end_date_str)
            if not end_date:
                return jsonify({"status": "error", "message": "Format tanggal selesai tidak valid."}), 400
            if end_date < start_date:
                return (
                    jsonify(
                        {
                            "status": "error",
                            "message": "Tanggal selesai tidak boleh lebih awal dari tanggal mulai.",
                        }
                    ),
                    400,
                )

        exp.title_id = title_id
        exp.title_en = title_en
        exp.company = company
        exp.description_id = description_id
        exp.description_en = description_en
        exp.tech_stack = tech_stack
        exp.start_date = start_date
        exp.end_date = end_date

        db.session.commit()
        return jsonify({"status": "success", "message": "Data pengalaman kerja disimpan!"}), 200
    except HTTPException:
        raise
    except Exception:
        db.session.rollback()
        app.logger.exception("Gagal menyimpan pengalaman kerja.")
        return jsonify({"status": "error", "message": "Gagal menyimpan pengalaman kerja."}), 500


@app.route("/admin/showcase/production/save", methods=["POST"])
@login_required
def save_production():
    saved_new_file = None
    try:
        prod_id = (request.form.get("id") or "").strip()
        old_filename = None
        if prod_id:
            try:
                parsed_id = int(prod_id)
            except ValueError:
                return jsonify({"status": "error", "message": "ID item produksi tidak valid."}), 400
            item = db.session.get(ProductionGallery, parsed_id)
            if not item:
                return jsonify({"status": "error", "message": "Item produksi tidak ditemukan."}), 404
            old_filename = item.image_filename
        else:
            item = ProductionGallery()
            db.session.add(item)

        title_id = clean_text(request.form.get("title_id"), max_len=100)
        title_en = clean_text(request.form.get("title_en"), max_len=100)
        category_id = clean_text(request.form.get("category_id"), max_len=50)
        category_en = clean_text(request.form.get("category_en"), max_len=50)
        description_id = clean_text(request.form.get("description_id"), max_len=3000, allow_newlines=True)
        description_en = clean_text(request.form.get("description_en"), max_len=3000, allow_newlines=True)

        if any(
            v is None
            for v in (title_id, title_en, category_id, category_en, description_id, description_en)
        ):
            return jsonify({"status": "error", "message": "Input melebihi panjang maksimal."}), 400
        if not all([title_id, title_en, category_id, category_en, description_id, description_en]):
            return jsonify({"status": "error", "message": "Semua kolom wajib diisi."}), 400

        file = request.files.get("image_file")
        if file and file.filename:
            filename, upload_err = validate_and_save_image(file, "prod")
            if upload_err:
                db.session.rollback()
                return jsonify({"status": "error", "message": upload_err}), 400
            saved_new_file = filename
            item.image_filename = filename
        elif not prod_id:
            item.image_filename = "default_placeholder.png"

        item.title_id = title_id
        item.title_en = title_en
        item.category_id = category_id
        item.category_en = category_en
        item.description_id = description_id
        item.description_en = description_en

        db.session.commit()
        if saved_new_file and old_filename and old_filename != saved_new_file:
            remove_uploaded_file_safely(old_filename)
        return jsonify({"status": "success", "message": "Item produksi berhasil disimpan!"}), 200
    except HTTPException:
        db.session.rollback()
        if saved_new_file:
            remove_uploaded_file_safely(saved_new_file)
        raise
    except Exception:
        db.session.rollback()
        if saved_new_file:
            remove_uploaded_file_safely(saved_new_file)
        app.logger.exception("Gagal menyimpan item produksi.")
        return jsonify({"status": "error", "message": "Gagal menyimpan item produksi."}), 500


@app.route("/admin/showcase/web/save", methods=["POST"])
@login_required
def save_web_project():
    saved_new_file = None
    try:
        web_id = (request.form.get("id") or "").strip()
        old_filename = None
        if web_id:
            try:
                parsed_id = int(web_id)
            except ValueError:
                return jsonify({"status": "error", "message": "ID proyek web tidak valid."}), 400
            project = db.session.get(WebProject, parsed_id)
            if not project:
                return jsonify({"status": "error", "message": "Proyek web tidak ditemukan."}), 404
            old_filename = project.image_filename
        else:
            project = WebProject()
            db.session.add(project)

        title = clean_text(request.form.get("title"), max_len=100)
        category = clean_text(request.form.get("category") or "Web App", max_len=50)
        tech_stack = clean_text(request.form.get("tech_stack"), max_len=200)
        challenge_id = clean_text(request.form.get("challenge_id"), max_len=3000, allow_newlines=True)
        challenge_en = clean_text(request.form.get("challenge_en"), max_len=3000, allow_newlines=True)
        solution_id = clean_text(request.form.get("solution_id") or "", max_len=5000, allow_newlines=True)
        solution_en = clean_text(request.form.get("solution_en") or "", max_len=5000, allow_newlines=True)
        impact_id = clean_text(request.form.get("impact_id") or "", max_len=3000, allow_newlines=True)
        impact_en = clean_text(request.form.get("impact_en") or "", max_len=3000, allow_newlines=True)
        live_url, live_err = sanitize_http_url(request.form.get("live_url"), max_len=200)
        github_url, gh_err = sanitize_http_url(request.form.get("github_url"), max_len=200)

        if live_err:
            return jsonify({"status": "error", "message": f"URL Demo: {live_err}"}), 400
        if gh_err:
            return jsonify({"status": "error", "message": f"URL GitHub: {gh_err}"}), 400
        if any(
            v is None
            for v in (
                title,
                category,
                tech_stack,
                challenge_id,
                challenge_en,
                solution_id,
                solution_en,
                impact_id,
                impact_en,
            )
        ):
            return jsonify({"status": "error", "message": "Input melebihi panjang maksimal."}), 400
        if not all([title, tech_stack, challenge_id, challenge_en]):
            return jsonify({"status": "error", "message": "Semua kolom wajib diisi."}), 400

        file = request.files.get("image_file")
        if file and file.filename:
            filename, upload_err = validate_and_save_image(file, "web")
            if upload_err:
                db.session.rollback()
                return jsonify({"status": "error", "message": upload_err}), 400
            saved_new_file = filename
            project.image_filename = filename
        elif not web_id:
            project.image_filename = "default_placeholder.png"

        if not project.slug:
            project.slug = generate_unique_slug(WebProject, title, exclude_id=project.id)
        project.title = title
        project.category = category or "Web App"
        project.is_featured = request.form.get("is_featured") in {"on", "true", "1"}
        project.tech_stack = tech_stack
        project.challenge_id = challenge_id
        project.challenge_en = challenge_en
        project.solution_id = solution_id
        project.solution_en = solution_en
        project.impact_id = impact_id
        project.impact_en = impact_en
        project.live_url = live_url
        project.github_url = github_url

        db.session.commit()
        if saved_new_file and old_filename and old_filename != saved_new_file:
            remove_uploaded_file_safely(old_filename)
        return jsonify({"status": "success", "message": "Proyek web berhasil disimpan!"}), 200
    except HTTPException:
        db.session.rollback()
        if saved_new_file:
            remove_uploaded_file_safely(saved_new_file)
        raise
    except Exception:
        db.session.rollback()
        if saved_new_file:
            remove_uploaded_file_safely(saved_new_file)
        app.logger.exception("Gagal menyimpan proyek web.")
        return jsonify({"status": "error", "message": "Gagal menyimpan proyek web."}), 500


@app.route("/admin/showcase/seed-starter", methods=["POST"])
@login_required
def seed_starter_projects():
    try:
        starter_specs = [
            {
                "title": "AI Menu & Street Sign Translator",
                "category": "AI & Language",
                "is_featured": True,
                "image_filename": "default_placeholder.png",
                "tech_stack": "Python, Flask, Gemini Vision API, Edge-TTS, Tailwind CSS",
                "challenge_id": "Menerjemahkan foto menu restoran Jepang/Mandarin beserta konteks budaya, peringatan bahan makanan, dan panduan pelafalan audio secara instan di perangkat mobile.",
                "challenge_en": "Translating Japanese/Mandarin restaurant menus from photos with cultural context, dietary alerts, and instant neural audio pronunciation on mobile devices.",
                "live_url": "",
                "github_url": "https://github.com/scarlet-azure",
            },
            {
                "title": "3D Lo-Fi Ambient Focus Timer",
                "category": "3D & Creative",
                "is_featured": True,
                "image_filename": "default_placeholder.png",
                "tech_stack": "Blender, Model-Viewer (WebGL), Web Audio API, JavaScript",
                "challenge_id": "Menggabungkan aset ruangan 3D minimalis hasil modeling Blender dengan Pomodoro timer dan pemutar musik gitar/saxophone akustik orisinal tanpa membebani performa browser.",
                "challenge_en": "Combining custom minimalist 3D room assets modeled in Blender with a Pomodoro timer and original acoustic guitar/saxophone loops with lightweight WebGL rendering.",
                "live_url": "",
                "github_url": "https://github.com/scarlet-azure",
            },
            {
                "title": "Spaced-Repetition Vocabulary Flashcards",
                "category": "AI & Language",
                "is_featured": False,
                "image_filename": "default_placeholder.png",
                "tech_stack": "Python, FastAPI, SM-2 Algorithm, Edge-TTS, Alpine.js",
                "challenge_id": "Membangun sistem pembelajaran kosakata Mandarin & Jepang berbasis algoritma pengulangan berjarak (SM-2) dengan sintesis suara neural yang responsif.",
                "challenge_en": "Building a Mandarin & Japanese vocabulary trainer powered by the SM-2 spaced repetition algorithm and responsive neural text-to-speech synthesis.",
                "live_url": "",
                "github_url": "https://github.com/scarlet-azure",
            },
        ]
        existing_titles = {p.title for p in WebProject.query.all()}
        to_add = []
        for spec in starter_specs:
            if spec["title"] not in existing_titles:
                spec_copy = dict(spec)
                spec_copy["slug"] = generate_unique_slug(WebProject, spec["title"])
                to_add.append(WebProject(**spec_copy))
        if not to_add:
            return (
                jsonify({"status": "success", "message": "Semua proyek starter sudah ada di database."}),
                200,
            )
        db.session.add_all(to_add)
        db.session.commit()
        return (
            jsonify(
                {
                    "status": "success",
                    "message": f"{len(to_add)} Proyek AI & Creative berhasil ditambahkan! Tinggal edit URL & gambarnya.",
                }
            ),
            200,
        )
    except Exception:
        db.session.rollback()
        app.logger.exception("Gagal menambahkan proyek starter.")
        return jsonify({"status": "error", "message": "Gagal menambahkan template proyek."}), 500


# =========================================================================
# ROUTE HAPUS DATA RESUME & SHOWCASE
# =========================================================================
@app.route("/admin/experience/delete/<int:id>", methods=["POST"])
@login_required
def delete_experience(id):
    return _delete_record(Experience, id, "Pengalaman kerja berhasil dihapus!")


@app.route("/admin/skill/delete/<int:id>", methods=["POST"])
@login_required
def delete_skill(id):
    return _delete_record(Skill, id, "Keahlian berhasil dihapus!")


@app.route("/admin/achievement/delete/<int:id>", methods=["POST"])
@login_required
def delete_achievement(id):
    return _delete_record(Achievement, id, "Prestasi/Organisasi berhasil dihapus!")


@app.route("/admin/showcase/production/delete/<int:id>", methods=["POST"])
@login_required
def delete_production(id):
    return _delete_record(ProductionGallery, id, "Item produksi berhasil dihapus!", image_attr="image_filename")


@app.route("/admin/note/save", methods=["POST"])
@login_required
def save_note():
    try:
        note, err_resp = _load_or_new(NotePost, request.form.get("id"), "catatan")
        if err_resp:
            return err_resp

        category = clean_text(request.form.get("category") or "Engineering", max_len=50)
        title_id = clean_text(request.form.get("title_id"), max_len=160)
        title_en = clean_text(request.form.get("title_en"), max_len=160)
        summary_id = clean_text(request.form.get("summary_id"), max_len=320)
        summary_en = clean_text(request.form.get("summary_en"), max_len=320)
        content_id = clean_text(request.form.get("content_id"), max_len=20000, allow_newlines=True)
        content_en = clean_text(request.form.get("content_en"), max_len=20000, allow_newlines=True)
        custom_slug = clean_text(request.form.get("slug") or "", max_len=120)

        if any(
            v is None
            for v in (category, title_id, title_en, summary_id, summary_en, content_id, content_en, custom_slug)
        ):
            return jsonify({"status": "error", "message": "Input melebihi batas panjang maksimal."}), 400
        if not all([category, title_id, title_en, summary_id, summary_en, content_id, content_en]):
            return jsonify({"status": "error", "message": "Semua kolom artikel wajib diisi."}), 400

        slug_source = custom_slug or title_en or title_id
        note.slug = generate_unique_slug(NotePost, slug_source, exclude_id=note.id)
        note.category = category
        note.title_id = title_id
        note.title_en = title_en
        note.summary_id = summary_id
        note.summary_en = summary_en
        note.content_id = content_id
        note.content_en = content_en
        note.is_published = request.form.get("is_published") in {"on", "true", "1"}
        note.updated_at = jakarta_now()

        db.session.commit()
        return jsonify({"status": "success", "message": "Artikel Notes berhasil disimpan!"}), 200
    except HTTPException:
        raise
    except Exception:
        db.session.rollback()
        app.logger.exception("Gagal menyimpan artikel note.")
        return jsonify({"status": "error", "message": "Gagal menyimpan artikel."}), 500


@app.route("/admin/note/delete/<int:id>", methods=["POST"])
@login_required
def delete_note(id):
    return _delete_record(NotePost, id, "Artikel berhasil dihapus!")


# ==================== AUTO AI NOTES (GEMINI REST API — ZERO EXTRA DEPS) ====================
AI_NOTE_TOPIC_POOL = [
    ("Operations", "Mengurangi Waste Produksi Stiker Vinyl dengan Standardisasi File Pre-Press"),
    ("Operations", "Checklist Quality Control Warna CMYK Sebelum Naik Mesin Cetak Offset & Digital"),
    ("Data Analytics", "Membangun KPI Dashboard Produksi Harian Tanpa Software ERP Mahal"),
    ("Data Analytics", "Cara Membaca Tren Repeat Order dan Margin Klien Percetakan dengan SQL & Python"),
    ("Engineering", "Menjalankan 4 Web App Flask, FastAPI & Next.js di Satu VPS Tanpa Saling Mengganggu"),
    ("Engineering", "Kenapa SQLite + Gunicorn Cukup untuk Personal Website dan Kapan Harus Migrasi"),
    ("AI", "Automasi Estimasi Harga Cetak & Rekap Order Menggunakan LLM Tanpa Mengorbankan Akurasi"),
    ("AI", "Guardrail Praktis Saat Memakai AI untuk Konten dan Operasional Bisnis Kecil"),
    ("Operations", "Menjaga On-Time Delivery 98% di Lini Produksi Custom Order dengan Lead Time Ketat"),
    ("Engineering", "Hardening Dasar Aplikasi Web Python di Produksi: CSRF, Rate Limit, dan Upload Scan"),
]


def _generate_ai_note_payload(topic, category="Engineering"):
    """Panggil Gemini REST API (x-goog-api-key header) dan kembalikan draft bilingual terstruktur."""
    api_key = os.getenv("GEMINI_API_KEY", "").strip().strip('"').strip("'")
    if not api_key:
        return None, "GEMINI_API_KEY belum dikonfigurasi di .env.", 503

    model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip().strip('"').strip("'") or "gemini-2.5-flash"
    safe_topic = clean_text(topic, max_len=200)
    safe_category = clean_text(category or "Engineering", max_len=50) or "Engineering"
    if not safe_topic:
        return None, "Topik artikel wajib diisi.", 400

    prompt = (
        "Kamu adalah asisten editorial untuk Daniel Setiawan, General Manager percetakan & pengembang web/AI.\n"
        f"Kategori: {safe_category}\n"
        f"Topik: {safe_topic}\n\n"
        "Tulis catatan praktis bilingual (Bahasa Indonesia & English) yang lugas, konkret, dan bisa langsung diterapkan.\n"
        "Aturan gaya bahasa:\n"
        "- Gunakan kalimat pendek, aktif, dan berbasis pengalaman operasional/engineering nyata.\n"
        "- DILARANG memakai klise AI seperti: delve, synergistic, game-changer, realm, unlock, elevate, landscape, "
        "'di era digital saat ini', atau pembukaan bertele-tele.\n"
        "- Format content_id dan content_en dalam Markdown (gunakan ## heading, bullet list '-', dan contoh langkah atau kode singkat).\n"
        "- Panjang masing-masing konten sekitar 250-450 kata.\n\n"
        "Kembalikan HANYA objek JSON valid dengan tepat 6 key:\n"
        '{"title_id": "...", "title_en": "...", "summary_id": "...", "summary_en": "...", '
        '"content_id": "...", "content_en": "..."}'
    )

    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    body = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "responseMimeType": "application/json",
            "temperature": 0.6,
            "maxOutputTokens": 4096,
        },
    }

    try:
        resp = requests.post(
            url,
            headers={"x-goog-api-key": api_key, "Content-Type": "application/json"},
            json=body,
            timeout=35,
        )
    except Exception:
        app.logger.exception("Gagal menghubungi Gemini API untuk AI Note.")
        return None, "Gagal menghubungi Gemini API (timeout atau gangguan jaringan).", 502

    if resp.status_code != 200:
        err_detail = ""
        try:
            err_detail = clean_text(resp.json().get("error", {}).get("message", ""), max_len=180)
        except Exception:
            pass
        app.logger.warning("Gemini API returned HTTP %s: %s", resp.status_code, err_detail)
        msg = f"Gemini API mengembalikan status {resp.status_code}"
        if err_detail:
            msg = f"{msg}: {err_detail}"
        return None, msg, 502

    try:
        data = resp.json()
        raw_text = data["candidates"][0]["content"]["parts"][0]["text"].strip()
        if raw_text.startswith("```"):
            raw_text = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_text, flags=re.DOTALL).strip()
        parsed = json.loads(raw_text)
    except Exception:
        app.logger.warning("Gagal mem-parsing respons JSON dari Gemini API.")
        return None, "Respons AI tidak valid JSON. Coba ulangi.", 502

    if not isinstance(parsed, dict):
        return None, "Format respons AI tidak sesuai.", 502

    payload = {
        "category": safe_category,
        "title_id": clean_text(parsed.get("title_id"), max_len=160),
        "title_en": clean_text(parsed.get("title_en"), max_len=160),
        "summary_id": clean_text(parsed.get("summary_id"), max_len=320),
        "summary_en": clean_text(parsed.get("summary_en"), max_len=320),
        "content_id": clean_text(parsed.get("content_id"), max_len=20000, allow_newlines=True),
        "content_en": clean_text(parsed.get("content_en"), max_len=20000, allow_newlines=True),
    }
    if not all(payload[k] for k in ("title_id", "title_en", "summary_id", "summary_en", "content_id", "content_en")):
        return None, "Draft AI tidak lengkap. Coba ulangi dengan topik yang lebih spesifik.", 502

    return payload, None, 200


@app.route("/admin/note/generate", methods=["POST"])
@login_required
def generate_ai_note():
    client_ip = get_client_ip()
    if is_rate_limited("ai_note_gen", client_ip, limit=10, window_seconds=3600):
        return jsonify({"status": "error", "message": "Batas generate AI tercapai (10/jam). Coba lagi nanti."}), 429

    req_data = request.get_json(silent=True) or request.form
    topic = clean_text(req_data.get("topic"), max_len=200)
    category = clean_text(req_data.get("category") or "Engineering", max_len=50) or "Engineering"
    if not topic:
        return jsonify({"status": "error", "message": "Masukkan topik terlebih dahulu."}), 400

    record_rate_limit("ai_note_gen", client_ip)
    payload, err, status_code = _generate_ai_note_payload(topic, category)
    if err:
        return jsonify({"status": "error", "message": err}), status_code

    return jsonify({"status": "success", "data": payload, "message": "Draft AI berhasil dibuat. Silakan review sebelum publikasi."}), 200


@app.route("/admin/showcase/web/delete/<int:id>", methods=["POST"])
@login_required
def delete_web_project(id):
    return _delete_record(WebProject, id, "Proyek web berhasil dihapus!", image_attr="image_filename")


# =========================================================================
# KAMUS TEKS MULTIBAHASA
# =========================================================================
MULTILINGUAL_DATA = {
    "id": {
        "name": "Daniel Setiawan",
        "title": "General Manager, Surya Abadi Printing",
        "bio": "Memimpin operasional cetak stiker vinyl statis di Surya Abadi Printing (10+ tahun, anggaran Rp 2M+/tahun, 98% tepat waktu), sambil membangun aplikasi web dan alat AI.",
        "meta_title": "Daniel Setiawan — General Manager Surya Abadi Printing & Web Developer",
        "meta_desc": "Portofolio Daniel Setiawan, General Manager Surya Abadi Printing di Jakarta. Spesialisasi produksi cetak stiker vinyl statis, analisis data operasional, dan pengembangan web.",
        "current_lang": "id",
        "switch_lang_text": "Switch to English",
        "switch_lang_code": "en",
    },
    "en": {
        "name": "Daniel Setiawan",
        "title": "General Manager, Surya Abadi Printing",
        "bio": "Leading static vinyl sticker production at Surya Abadi Printing (10+ years, Rp 2B+ annual budget, 98% on-time delivery), while building web and AI tools.",
        "meta_title": "Daniel Setiawan — General Manager at Surya Abadi Printing & Web Developer",
        "meta_desc": "Portfolio of Daniel Setiawan, General Manager at Surya Abadi Printing in Jakarta. Static vinyl sticker production, operations analytics, and web engineering.",
        "current_lang": "en",
        "switch_lang_text": "Ubah ke Bahasa Indonesia",
        "switch_lang_code": "id",
    },
}

RESUME_TEXTS = {
    "id": {
        "back_hub": "Beranda",
        "about_tag": "Profil Singkat",
        "bio": "Memimpin operasional cetak stiker vinyl statis di Surya Abadi Printing (10+ tahun, anggaran Rp 2M+/tahun, 98% tepat waktu), sambil membangun aplikasi web dan alat AI.",
        "skills_title": "Keahlian Utama",
        "history_title": "Riwayat Profesional",
        "org_title": "Organisasi",
        "achieve_title": "Penghargaan & Sertifikasi",
        "download_cv": "Unduh CV (PDF)",
        "meta_title": "Resume Daniel Setiawan — General Manager Surya Abadi Printing & Web Developer",
        "meta_desc": "Riwayat kerja Daniel Setiawan sebagai General Manager Surya Abadi Printing, Mentor Data Analytics, dan Web Developer.",
        "current_lang": "id",
        "switch_lang_code": "en",
    },
    "en": {
        "back_hub": "Home",
        "about_tag": "Profile",
        "bio": "Leading static vinyl sticker production at Surya Abadi Printing (10+ years, Rp 2B+ annual budget, 98% on-time delivery), while building web and AI tools.",
        "skills_title": "Core Skills",
        "history_title": "Work History",
        "org_title": "Organizations",
        "achieve_title": "Awards & Certifications",
        "download_cv": "Download CV (PDF)",
        "meta_title": "Daniel Setiawan's Resume — General Manager at Surya Abadi Printing & Web Developer",
        "meta_desc": "Work history of Daniel Setiawan: General Manager at Surya Abadi Printing, Data Analytics Mentor, and Web Developer.",
        "current_lang": "en",
        "switch_lang_code": "id",
    },
}

IMPACT_METRICS = {
    "id": [
        {"value": "10+ Thn", "label": "Industri & Operasional"},
        {"value": "Rp 2M+", "label": "Anggaran / Tahun"},
        {"value": "98%", "label": "On-Time Delivery"},
        {"value": "30+", "label": "Proyek Web & AI"},
    ],
    "en": [
        {"value": "10+ Yrs", "label": "Printing & Ops"},
        {"value": "Rp 2B+", "label": "Annual Budget"},
        {"value": "98%", "label": "On-Time Delivery"},
        {"value": "30+", "label": "Web & AI Projects"},
    ],
}

PERSON_JSONLD = {
    "@context": "https://schema.org",
    "@type": "Person",
    "name": "Daniel Setiawan",
    "url": "https://www.danielsetiawan.com/",
    "image": "https://www.danielsetiawan.com/static/images/profile-photo-daniel-setiawan.jpg",
    "jobTitle": "General Manager",
    "worksFor": {
        "@type": "Organization",
        "name": "Surya Abadi Printing",
        "url": "https://suryaabadiprinting.com",
    },
    "address": {
        "@type": "PostalAddress",
        "addressLocality": "Jakarta",
        "addressCountry": "ID",
    },
    "knowsAbout": [
        "Operations Management",
        "Static Vinyl Sticker Printing",
        "Data Analytics",
        "Web Development",
        "Python",
        "AI Applications",
    ],
    "sameAs": [
        "https://linkedin.com/in/danielsetiawan22",
        "https://github.com/scarlet-azure",
        "https://instagram.com/_danielstwn",
        "https://facebook.com/danielsetiawan22",
    ],
}

CONTACT_CATEGORIES = {
    "general": {"id": "Diskusi Umum / Peluang Karir", "en": "General Inquiry / Career Opportunity", "prefix": ""},
    "tech": {"id": "Proyek Web Development & AI", "en": "Web Development & AI Project", "prefix": "[Web/AI] "},
    "mentoring": {"id": "Mentoring Data Analytics / Speaking", "en": "Data Analytics Mentoring / Speaking", "prefix": "[Mentoring] "},
    "printing": {"id": "Penawaran Cetak Stiker / Kemasan (Surya Abadi Printing)", "en": "Sticker / Packaging Print Inquiry (Surya Abadi Printing)", "prefix": "[Surya Abadi Printing] "},
}

CONTACT_TEXTS = {
    "id": {
        "meta_title": "Hubungi Daniel Setiawan | Hubungi via Email",
        "meta_desc": "Kirimkan penawaran proyek, diskusi bisnis, atau peluang kerja langsung kepada Daniel Setiawan melalui formulir kontak resmi di sini.",
        "title": "Hubungi Saya",
        "subtitle": "Kirimkan pesan, pertanyaan, atau peluang kolaborasi bisnis Anda di sini.",
        "label_category": "Kategori Kebutuhan",
        "label_name": "Nama Lengkap",
        "label_email": "Alamat Email",
        "label_subject": "Subjek / Perihal",
        "label_message": "Isi Pesan",
        "printing_hint_title": "Butuh Penawaran Cepat Cetak Stiker / Kemasan?",
        "printing_hint_body": "Anda tetap bisa mengirim pesan lewat formulir di bawah, atau langsung kunjungi profil resmi perusahaan kami di Surya Abadi Printing.",
        "printing_hint_cta": "Kunjungi suryaabadiprinting.com",
        "btn_send": "Kirim Pesan",
        "btn_sending": "Mengirim...",
        "current_lang": "id",
        "switch_lang_code": "en",
    },
    "en": {
        "meta_title": "Contact Daniel Setiawan | Get in Touch",
        "meta_desc": "Send project inquiries, business discussions, or career opportunities directly to Daniel Setiawan via the official contact form here.",
        "title": "Get In Touch",
        "subtitle": "Send your messages, inquiries, or business collaboration opportunities here.",
        "label_category": "Inquiry Category",
        "label_name": "Full Name",
        "label_email": "Email Address",
        "label_subject": "Subject",
        "label_message": "Message Content",
        "printing_hint_title": "Looking for Static Vinyl Sticker or Packaging Printing?",
        "printing_hint_body": "Feel free to submit your inquiry below, or visit our official company profile at Surya Abadi Printing.",
        "printing_hint_cta": "Visit suryaabadiprinting.com",
        "btn_send": "Send Message",
        "btn_sending": "Sending...",
        "current_lang": "en",
        "switch_lang_code": "id",
    },
}


# ================= RUTE HALAMAN UTAMA PUBLIK =================
@app.route("/")
def home():
    lang = request.args.get("lang", "id")
    if lang not in MULTILINGUAL_DATA:
        lang = "id"
    profile_data = MULTILINGUAL_DATA[lang].copy()

    profile_db = ProfileSection.query.first()
    if profile_db:
        db_bio = profile_db.bio_id if lang == "id" else profile_db.bio_en
        if db_bio:
            profile_data["bio"] = db_bio

    web_count = WebProject.query.count()
    notes_count = NotePost.query.filter_by(is_published=True).count()

    profile_data["links"] = [
        {
            "name": "Find Out About Me" if lang == "en" else "Ketahui Tentang Saya",
            "url": f"/resume?lang={lang}",
            "icon": "fas fa-file-invoice",
            "is_internal": True,
            "is_primary": True,
            "subtext": "Professional resume, experience & skills"
            if lang == "en"
            else "Riwayat hidup, pengalaman & keahlian",
        },
        {
            "name": "Interactive Works & AI Lab" if lang == "en" else "Showcase Karya & AI Lab",
            "url": f"/showcase?lang={lang}",
            "icon": "fas fa-layer-group",
            "is_internal": True,
            "is_primary": False,
            "badge": f"{web_count} Apps" if web_count > 0 else "New",
            "subtext": "AI tools, 3D web apps & print productions"
            if lang == "en"
            else "Aplikasi AI, web 3D interaktif & hasil cetak",
        },
        {
            "name": "Engineering & Ops Notes" if lang == "en" else "Catatan & Artikel",
            "url": f"/notes?lang={lang}",
            "icon": "fas fa-feather-alt",
            "is_internal": True,
            "is_primary": False,
            "badge": f"{notes_count} Posts" if notes_count > 0 else "Blog",
            "subtext": "Insights on printing ops, data analytics & AI"
            if lang == "en"
            else "Tulisan seputar operasional, data analytics & AI",
        },
        {
            "name": "Check my GitHub" if lang == "en" else "Lihat GitHub Saya",
            "url": "https://github.com/scarlet-azure",
            "icon": "fab fa-github",
            "is_internal": False,
            "is_primary": False,
            "subtext": "Explore open-source code repositories"
            if lang == "en"
            else "Eksplorasi repositori kode terbuka",
        },
        {
            "name": "Let's Connect!" if lang == "en" else "Mari Berdiskusi",
            "url": f"/contact?lang={lang}",
            "icon": "fas fa-envelope",
            "is_internal": True,
            "is_primary": False,
            "subtext": "Project inquiries & business collaboration"
            if lang == "en"
            else "Penawaran proyek & kolaborasi bisnis",
        },
    ]
    return render_template(
        "index.html",
        user=profile_data,
        metrics=IMPACT_METRICS[lang],
        person_jsonld=PERSON_JSONLD,
    )


@app.route("/resume")
def resume_page():
    lang = request.args.get("lang", "id")
    if lang not in RESUME_TEXTS:
        lang = "id"
    ui = RESUME_TEXTS[lang].copy()

    profile_db = ProfileSection.query.first()
    if profile_db:
        ui["bio"] = profile_db.bio_id if lang == "id" else profile_db.bio_en

    user_data = {"name": "Daniel Setiawan", "current_lang": lang}

    experiences = Experience.query.order_by(
        Experience.end_date.is_(None).desc(), Experience.start_date.desc()
    ).all()
    skills = Skill.query.order_by(Skill.id.asc()).all()
    achievements_data = Achievement.query.order_by(Achievement.id.desc()).all()

    return render_template(
        "resume.html",
        ui=ui,
        user=user_data,
        metrics=IMPACT_METRICS[lang],
        person_jsonld=PERSON_JSONLD,
        experiences=experiences,
        skills=skills,
        achievements=achievements_data,
    )


@app.route("/showcase")
def showcase_page():
    lang = request.args.get("lang", "id")
    if lang not in ("id", "en"):
        lang = "id"

    gallery_items = ProductionGallery.query.order_by(ProductionGallery.id.desc()).all()
    web_projects = WebProject.query.order_by(
        WebProject.is_featured.desc(), WebProject.id.desc()
    ).all()
    categories = sorted({p.category for p in web_projects if p.category})

    nav_texts = {
        "id": {
            "meta_title": "Showcase Portofolio | Daniel Setiawan",
            "meta_desc": "Koleksi aplikasi AI interaktif, proyek pengembangan web, dan portofolio produksi cetak skala nasional oleh Daniel Setiawan.",
            "badge_top": "Lab Interaktif & Portofolio Industri",
            "title": "Showcase Portofolio",
            "back": "Kembali ke Hub",
            "subtitle": "Eksplorasi aplikasi AI interaktif, eksperimen web kreatif, dan produksi cetak skala nasional.",
            "sec_web": "AI Lab & Web Engineering",
            "sec_print": "Produksi & Karya Cetak",
            "empty_web": "Belum ada portofolio aplikasi web.",
            "empty_print": "Belum ada dokumentasi produksi cetak.",
            "tab_all": "Semua Proyek",
            "btn_preview": "Pratinjau Live",
            "btn_demo": "Buka Tab Baru",
            "featured": "Unggulan",
            "loading_preview": "Memuat aplikasi interaktif...",
            "fallback_preview": "Tidak muncul? Buka langsung di tab penuh →",
        },
        "en": {
            "meta_title": "Portfolio Showcase | Daniel Setiawan",
            "meta_desc": "Explore interactive AI applications, creative web engineering projects, and national-scale print productions by Daniel Setiawan.",
            "badge_top": "Interactive Lab & Industrial Portfolio",
            "title": "Portfolio Showcase",
            "back": "Back to Hub",
            "subtitle": "Exploration of interactive AI applications, creative web experiments, and national-scale print production.",
            "sec_web": "AI Lab & Web Engineering",
            "sec_print": "Production & Print Works",
            "empty_web": "No web application portfolio items yet.",
            "empty_print": "No print production documentation yet.",
            "tab_all": "All Projects",
            "btn_preview": "Quick Preview",
            "btn_demo": "Open App",
            "featured": "Featured",
            "loading_preview": "Loading interactive app...",
            "fallback_preview": "Not loading? Open directly in a new tab →",
        },
    }

    return render_template(
        "showcase.html",
        gallery=gallery_items,
        projects=web_projects,
        categories=categories,
        lang=lang,
        ui=nav_texts[lang],
    )


@app.route("/showcase/<string:slug>")
def project_detail_page(slug):
    lang = request.args.get("lang", "id")
    if lang not in ("id", "en"):
        lang = "id"

    project = WebProject.query.filter_by(slug=slug).first()
    if not project:
        abort(404)

    related = (
        WebProject.query.filter(WebProject.id != project.id)
        .order_by(WebProject.is_featured.desc(), WebProject.id.desc())
        .limit(2)
        .all()
    )

    ui = {
        "id": {
            "back": "Kembali ke Showcase",
            "challenge_heading": "Tantangan & Latar Belakang",
            "solution_heading": "Arsitektur & Pendekatan Solusi",
            "impact_heading": "Dampak & Pelajaran Utama",
            "stack_heading": "Teknologi yang Digunakan",
            "btn_live": "Buka Aplikasi Live",
            "btn_source": "Lihat Source Code",
            "related_heading": "Proyek Lainnya",
            "featured": "Unggulan",
            "discuss_cta": "Tertarik membangun solusi serupa? Mari berdiskusi",
        },
        "en": {
            "back": "Back to Showcase",
            "challenge_heading": "Challenge & Context",
            "solution_heading": "Architecture & Solution Approach",
            "impact_heading": "Impact & Key Takeaways",
            "stack_heading": "Technology Stack",
            "btn_live": "Open Live App",
            "btn_source": "View Source Code",
            "related_heading": "More Projects",
            "featured": "Featured",
            "discuss_cta": "Interested in building something similar? Let's talk",
        },
    }[lang]

    challenge_text = project.challenge_id if lang == "id" else project.challenge_en
    solution_raw = project.solution_id if lang == "id" else project.solution_en
    impact_raw = project.impact_id if lang == "id" else project.impact_en

    software_jsonld = {
        "@context": "https://schema.org",
        "@type": "SoftwareApplication",
        "name": project.title,
        "applicationCategory": project.category or "WebApplication",
        "description": challenge_text,
        "author": {"@type": "Person", "name": "Daniel Setiawan", "url": "https://www.danielsetiawan.com/"},
        "url": project.live_url or request.url,
    }

    return render_template(
        "project_detail.html",
        project=project,
        related=related,
        lang=lang,
        ui=ui,
        challenge_text=challenge_text,
        solution_html=render_safe_markdown(solution_raw) if solution_raw else None,
        impact_html=render_safe_markdown(impact_raw) if impact_raw else None,
        software_jsonld=software_jsonld,
    )


@app.route("/notes")
def notes_page():
    lang = request.args.get("lang", "id")
    if lang not in ("id", "en"):
        lang = "id"

    posts = (
        NotePost.query.filter_by(is_published=True)
        .order_by(NotePost.created_at.desc())
        .all()
    )
    categories = sorted({p.category for p in posts if p.category})
    enriched = [
        {
            "post": p,
            "read_mins": estimate_reading_time(p.content_id if lang == "id" else p.content_en),
        }
        for p in posts
    ]

    ui = {
        "id": {
            "meta_title": "Catatan & Artikel | Daniel Setiawan",
            "meta_desc": "Tulisan dan catatan praktis seputar manajemen operasional percetakan, data analytics, serta pengembangan aplikasi web & AI oleh Daniel Setiawan.",
            "badge_top": "Catatan Engineering & Operasional",
            "title": "Catatan & Artikel",
            "subtitle": "Berbagi praktik nyata seputar efisiensi operasional percetakan, analisis data bisnis, dan eksperimen web/AI.",
            "back": "Kembali ke Hub",
            "tab_all": "Semua Topik",
            "read_more": "Baca Selengkapnya",
            "min_read": "menit baca",
            "empty": "Belum ada artikel yang dipublikasikan. Segera hadir!",
        },
        "en": {
            "meta_title": "Engineering & Ops Notes | Daniel Setiawan",
            "meta_desc": "Practical articles and notes on printing operations, data analytics, and web/AI engineering by Daniel Setiawan.",
            "badge_top": "Engineering & Operations Notes",
            "title": "Notes & Articles",
            "subtitle": "Sharing real-world lessons on printing operations efficiency, business data analytics, and web/AI experiments.",
            "back": "Back to Hub",
            "tab_all": "All Topics",
            "read_more": "Read Article",
            "min_read": "min read",
            "empty": "No published articles yet. Stay tuned!",
        },
    }[lang]

    return render_template(
        "notes.html",
        items=enriched,
        categories=categories,
        lang=lang,
        ui=ui,
    )


@app.route("/notes/<string:slug>")
def note_detail_page(slug):
    lang = request.args.get("lang", "id")
    if lang not in ("id", "en"):
        lang = "id"

    post = NotePost.query.filter_by(slug=slug, is_published=True).first()
    if not post:
        abort(404)

    title = post.title_id if lang == "id" else post.title_en
    summary = post.summary_id if lang == "id" else post.summary_en
    raw_content = post.content_id if lang == "id" else post.content_en
    content_html = render_safe_markdown(raw_content)
    read_mins = estimate_reading_time(raw_content)

    article_jsonld = {
        "@context": "https://schema.org",
        "@type": "BlogPosting",
        "headline": title,
        "description": summary,
        "datePublished": post.created_at.isoformat() if post.created_at else "",
        "dateModified": post.updated_at.isoformat() if post.updated_at else "",
        "author": {"@type": "Person", "name": "Daniel Setiawan", "url": "https://www.danielsetiawan.com/"},
        "mainEntityOfPage": request.url,
    }

    ui = {
        "id": {
            "back": "Kembali ke Catatan",
            "min_read": "menit baca",
            "discuss_cta": "Punya pertanyaan atau ingin berdiskusi tentang topik ini?",
            "discuss_btn": "Hubungi Saya",
        },
        "en": {
            "back": "Back to Notes",
            "min_read": "min read",
            "discuss_cta": "Have questions or want to discuss this topic?",
            "discuss_btn": "Get in Touch",
        },
    }[lang]

    return render_template(
        "note_detail.html",
        post=post,
        title=title,
        summary=summary,
        content_html=content_html,
        read_mins=read_mins,
        article_jsonld=article_jsonld,
        lang=lang,
        ui=ui,
    )


@app.route("/contact", methods=["GET"])
def contact_page():
    lang = request.args.get("lang", "id")
    if lang not in CONTACT_TEXTS:
        lang = "id"
    ui = CONTACT_TEXTS[lang].copy()
    categories = [
        {"key": key, "label": info[lang]} for key, info in CONTACT_CATEGORIES.items()
    ]
    booking_url, booking_err = sanitize_http_url(app.config.get("BOOKING_URL", ""), max_len=250)
    if booking_err:
        booking_url = ""
    return render_template(
        "contact.html",
        ui=ui,
        contact_categories=categories,
        booking_url=booking_url,
        turnstile_site_key=app.config["TURNSTILE_SITE_KEY"],
    )


@app.route("/contact/submit", methods=["POST"])
def contact_submit():
    lang = request.args.get("lang", "id")
    if lang not in ("id", "en"):
        lang = "id"

    client_ip = get_client_ip()
    if is_rate_limited("contact_submit", client_ip, limit=5, window_seconds=900):
        msg = (
            "Terlalu banyak pesan terkirim dalam waktu singkat. Coba lagi 15 menit lagi."
            if lang == "id"
            else "Too many messages sent recently. Please try again in 15 minutes."
        )
        return jsonify({"status": "error", "message": msg}), 429

    category_key = (request.form.get("category") or "general").strip().lower()
    if category_key not in CONTACT_CATEGORIES:
        category_key = "general"
    subject_prefix = CONTACT_CATEGORIES[category_key]["prefix"]

    name = clean_text(request.form.get("name"), max_len=100)
    email = clean_text(request.form.get("email"), max_len=100)
    subject = clean_text(request.form.get("subject"), max_len=150)
    message = clean_text(request.form.get("message"), max_len=5000, allow_newlines=True)
    turnstile_token = (request.form.get("cf-turnstile-response") or "").strip()

    if any(v is None for v in (name, email, subject, message)):
        msg = (
            "Salah satu kolom melebihi batas panjang karakter maksimal."
            if lang == "id"
            else "One or more fields exceed the maximum allowed length."
        )
        return jsonify({"status": "error", "message": msg}), 400

    if not all([name, email, subject, message]):
        msg = "Semua kolom wajib diisi." if lang == "id" else "All fields are required."
        return jsonify({"status": "error", "message": msg}), 400

    if subject_prefix and not subject.startswith(subject_prefix):
        subject = f"{subject_prefix}{subject}"[:150]

    if not EMAIL_REGEX.match(email):
        msg = "Format email tidak valid." if lang == "id" else "Invalid email format."
        return jsonify({"status": "error", "message": msg}), 400

    # Verifikasi Cloudflare Turnstile (canonical siteverify: fail-closed + action + hostname + idempotency_key)
    turnstile_secret = (
        os.getenv("TURNSTILE_SECRET_KEY") or os.getenv("TURNSTILE_SECRET") or ""
    ).strip()
    if app.config.get("TURNSTILE_ENABLED", True) and turnstile_secret:
        if not turnstile_token or len(turnstile_token) > 2048:
            msg = (
                "Harap selesaikan verifikasi keamanan."
                if lang == "id"
                else "Please complete the security check."
            )
            return jsonify({"status": "error", "message": msg}), 400
        try:
            verify_res = requests.post(
                "https://challenges.cloudflare.com/turnstile/v0/siteverify",
                data={
                    "secret": turnstile_secret,
                    "response": turnstile_token,
                    "remoteip": client_ip,
                    "idempotency_key": str(uuid.uuid4()),
                },
                timeout=5,
            ).json()

            if not verify_res.get("success"):
                app.logger.warning(
                    "Turnstile verification failed: error-codes=%s",
                    verify_res.get("error-codes"),
                )
                msg = (
                    "Verifikasi keamanan gagal, silakan coba lagi."
                    if lang == "id"
                    else "Security verification failed, please try again."
                )
                return jsonify({"status": "error", "message": msg}), 400

            returned_action = (verify_res.get("action") or "").strip()
            if returned_action and returned_action != "contact_submit":
                app.logger.warning("Turnstile action mismatch: %s", returned_action)
                msg = (
                    "Verifikasi keamanan tidak cocok, silakan muat ulang halaman."
                    if lang == "id"
                    else "Security verification mismatch, please reload and try again."
                )
                return jsonify({"status": "error", "message": msg}), 400

            returned_host = (verify_res.get("hostname") or "").strip().lower()
            allowed_hosts = app.config.get("TURNSTILE_ALLOWED_HOSTNAMES") or set()
            if returned_host and allowed_hosts and returned_host not in allowed_hosts:
                app.logger.warning("Turnstile hostname mismatch: %s", returned_host)
                msg = (
                    "Verifikasi domain keamanan gagal."
                    if lang == "id"
                    else "Security domain verification failed."
                )
                return jsonify({"status": "error", "message": msg}), 400
        except Exception:
            app.logger.exception("Gagal menghubungi layanan Cloudflare Turnstile.")
            msg = (
                "Layanan verifikasi keamanan sedang tidak tersedia. Silakan coba sesaat lagi."
                if lang == "id"
                else "Security verification service is temporarily unavailable. Please try again shortly."
            )
            return jsonify({"status": "error", "message": msg}), 503

    try:
        new_msg = ContactMessage(
            name=name,
            email=email,
            subject=subject,
            message=message,
            created_at=jakarta_now(),
        )
        db.session.add(new_msg)
        db.session.commit()
        record_rate_limit("contact_submit", client_ip)
        send_email_notification(name, email, subject, message)

        msg = (
            "Pesan berhasil terkirim! Terima kasih telah menghubungi saya."
            if lang == "id"
            else "Message sent successfully! Thank you for reaching out."
        )
        return jsonify({"status": "success", "message": msg}), 200
    except Exception:
        db.session.rollback()
        app.logger.exception("Gagal menyimpan pesan kontak.")
        msg = "Terjadi kesalahan server." if lang == "id" else "Server error occurred."
        return jsonify({"status": "error", "message": msg}), 500


@app.route("/robots.txt")
def robots():
    lines = [
        "User-agent: *",
        "Disallow: /admin",
        "Allow: /",
        "Sitemap: https://www.danielsetiawan.com/sitemap.xml",
    ]
    return "\n".join(lines), 200, {"Content-Type": "text/plain; charset=utf-8"}


@app.route("/sitemap.xml")
def sitemap():
    base = "https://www.danielsetiawan.com"
    urls = [
        (f"{base}/", "1.0"),
        (f"{base}/resume", "0.8"),
        (f"{base}/showcase", "0.8"),
        (f"{base}/notes", "0.8"),
        (f"{base}/contact", "0.7"),
    ]
    for proj in WebProject.query.order_by(WebProject.id.desc()).all():
        if proj.slug:
            urls.append((f"{base}/showcase/{proj.slug}", "0.7"))
    for post in NotePost.query.filter_by(is_published=True).order_by(NotePost.created_at.desc()).all():
        if post.slug:
            urls.append((f"{base}/notes/{post.slug}", "0.7"))

    entries = "\n".join(
        f"    <url>\n        <loc>{escape(loc)}</loc>\n        <priority>{prio}</priority>\n    </url>"
        for loc, prio in urls
    )
    xml = f'<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n{entries}\n</urlset>'
    return xml, 200, {"Content-Type": "application/xml; charset=utf-8"}


# ================= CLI AMAN UNTUK RESET PASSWORD ADMIN DI VPS =================
@app.cli.command("reset-admin-password")
def cli_reset_admin_password():
    """Reset password admin secara aman melalui terminal VPS."""
    import getpass

    username = (input("Username admin [admin]: ") or "admin").strip()
    admin = AdminUser.query.filter_by(username=username).first()
    if not admin:
        print(f"User '{username}' tidak ditemukan.")
        return

    new_pw = getpass.getpass("Password baru (min 12 karakter, huruf besar/kecil, angka, simbol): ")
    confirm_pw = getpass.getpass("Konfirmasi password baru: ")
    if new_pw != confirm_pw:
        print("Error: Konfirmasi password tidak cocok.")
        return

    ok, err = validate_password_strength(new_pw)
    if not ok:
        print(f"Error: {err}")
        return

    admin.password_hash = generate_password_hash(new_pw)
    db.session.commit()
    print(f"Berhasil! Password untuk '{username}' telah diperbarui.")


@app.cli.command("generate-ai-note")
@click.option("--topic", default="", help="Topik artikel (kosongkan untuk ambil otomatis dari pool).")
@click.option("--category", default="", help="Kategori artikel (default mengikuti topik).")
@click.option("--publish", is_flag=True, default=False, help="Langsung publikasikan (default: simpan sebagai Draft).")
def cli_generate_ai_note(topic, category, publish):
    """Generate artikel Notes bilingual otomatis via Gemini API (untuk cron / CLI)."""
    chosen_topic = clean_text(topic, max_len=200)
    chosen_category = clean_text(category, max_len=50)

    if not chosen_topic:
        existing_titles = {
            (row[0] or "").strip().lower()
            for row in NotePost.query.with_entities(NotePost.title_id).all()
        }
        existing_slugs = {
            (row[0] or "").strip().lower()
            for row in NotePost.query.with_entities(NotePost.slug).all()
        }
        for pool_cat, pool_topic in AI_NOTE_TOPIC_POOL:
            candidate_slug = slugify(pool_topic)
            if pool_topic.lower() not in existing_titles and candidate_slug not in existing_slugs:
                chosen_topic = pool_topic
                chosen_category = chosen_category or pool_cat
                break
        if not chosen_topic:
            click.echo("Semua topik di AI_NOTE_TOPIC_POOL sudah terpakai. Jalankan dengan --topic '...'.")
            raise SystemExit(1)

    chosen_category = chosen_category or "Engineering"
    payload, err, _ = _generate_ai_note_payload(chosen_topic, chosen_category)
    if err:
        click.echo(f"Error: {err}", err=True)
        raise SystemExit(1)

    note = NotePost(
        slug=generate_unique_slug(NotePost, payload["title_en"] or payload["title_id"]),
        category=payload["category"],
        title_id=payload["title_id"],
        title_en=payload["title_en"],
        summary_id=payload["summary_id"],
        summary_en=payload["summary_en"],
        content_id=payload["content_id"],
        content_en=payload["content_en"],
        is_published=bool(publish),
    )
    db.session.add(note)
    db.session.commit()
    status_label = "PUBLISHED" if note.is_published else "DRAFT"
    click.echo(f"OK [{status_label}] id={note.id} slug={note.slug} title={note.title_id}")


if __name__ == "__main__":
    if "SESSION_COOKIE_SECURE" not in os.environ:
        app.config["SESSION_COOKIE_SECURE"] = False
        app.config["REMEMBER_COOKIE_SECURE"] = False
    app.run(debug=False, host="127.0.0.1", port=8100)
