import atexit
import io
import os
import re
import shutil
import tempfile
import unittest
from datetime import date
from unittest.mock import patch

# Isolasi 100% dari database produksi di instance/ dan folder static/uploads/
TEST_TMPDIR = tempfile.mkdtemp(prefix="daniel_qa_")
TEST_INSTANCE_DIR = os.path.join(TEST_TMPDIR, "instance")
TEST_UPLOAD_DIR = os.path.join(TEST_TMPDIR, "uploads")
os.makedirs(TEST_INSTANCE_DIR, exist_ok=True)
os.makedirs(TEST_UPLOAD_DIR, exist_ok=True)
atexit.register(lambda: shutil.rmtree(TEST_TMPDIR, ignore_errors=True))

os.environ["INSTANCE_DIR"] = TEST_INSTANCE_DIR
os.environ["UPLOAD_DIR"] = TEST_UPLOAD_DIR
os.environ["SECRET_KEY"] = "test-secret-key-at-least-32-characters-long-999999"
os.environ["SESSION_COOKIE_SECURE"] = "false"
os.environ["GEOLOCATION_ENABLED"] = "false"
os.environ["TRUSTED_PROXY_COUNT"] = "0"
os.environ["TURNSTILE_ENABLED"] = "false"

from werkzeug.security import generate_password_hash

import app as web_app


VALID_MINIMAL_PNG = (
    b"\x89PNG\r\n\x1a\n"
    b"\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89"
    b"\x00\x00\x00\nIDATx\x9cc\x00\x01\x00\x00\x05\x00\x01\r\n-\xb4"
    b"\x00\x00\x00\x00IEND\xaeB`\x82"
)


class PortfolioSecurityAndQATestCase(unittest.TestCase):
    def setUp(self):
        self.app = web_app.app
        self.app.config.update(
            TESTING=True,
            SESSION_COOKIE_SECURE=False,
            REMEMBER_COOKIE_SECURE=False,
            TURNSTILE_ENABLED=False,
            CSRF_ENABLED=True,
            GEOLOCATION_ENABLED=False,
        )
        with self.app.app_context():
            web_app.db.drop_all()
            web_app.db.create_all()

            admin = web_app.AdminUser(
                username="admin",
                password_hash=generate_password_hash("StrongPass!2026"),
            )
            profile = web_app.ProfileSection(
                bio_id="Bio awal Indonesia",
                bio_en="Initial English bio",
            )
            exp_old = web_app.Experience(
                title_id="Developer",
                title_en="Developer",
                company="Old Co",
                start_date=date(2015, 1, 1),
                end_date=date(2018, 1, 1),
                description_id="Desc lama",
                description_en="Old desc",
                tech_stack="HTML, CSS",
            )
            exp_current = web_app.Experience(
                title_id="General Manager",
                title_en="General Manager",
                company="Current Co",
                start_date=date(2023, 2, 1),
                end_date=None,
                description_id="Desc sekarang",
                description_en="Current desc",
                tech_stack="Ops, Python",
            )
            skill = web_app.Skill(
                category="prod",
                name_id="Cetak Stiker Vinyl",
                name_en="Vinyl Sticker Printing",
                level_id="Ahli",
                level_en="Expert",
            )
            web_app.db.session.add_all([admin, profile, exp_old, exp_current, skill])
            web_app.db.session.commit()

        # Bersihkan upload folder antar test
        for fname in os.listdir(TEST_UPLOAD_DIR):
            fpath = os.path.join(TEST_UPLOAD_DIR, fname)
            if os.path.isfile(fpath):
                os.remove(fpath)

        self.client = self.app.test_client()
        self.browser_ua = (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
        )

    def tearDown(self):
        with self.app.app_context():
            web_app.db.session.remove()

    def _extract_csrf(self, html_bytes):
        html = html_bytes.decode("utf-8", errors="ignore")
        m = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        self.assertIsNotNone(m, "CSRF meta tag not found in response HTML")
        return m.group(1)

    def _login_admin(self, username="admin", password="StrongPass!2026"):
        page = self.client.get("/admin/login")
        token = self._extract_csrf(page.data)
        return self.client.post(
            "/admin/login",
            data={"username": username, "password": password, "csrf_token": token},
            follow_redirects=False,
        )

    # ==================== 1. PUBLIC PAGES, SEO & SECURITY HEADERS ====================
    def test_public_pages_bilingual_and_security_headers(self):
        for path in [
            "/",
            "/resume",
            "/showcase",
            "/contact",
            "/?lang=en",
            "/resume?lang=en",
            "/showcase?lang=en",
            "/contact?lang=en",
        ]:
            resp = self.client.get(path, headers={"User-Agent": self.browser_ua})
            self.assertEqual(resp.status_code, 200, f"Failed on {path}")
            self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
            self.assertIn("Content-Security-Policy", resp.headers)
            self.assertIn("Referrer-Policy", resp.headers)
            self.assertIn("Permissions-Policy", resp.headers)
            body = resp.data.decode("utf-8")
            self.assertNotIn("user-scalable=no", body)
            self.assertNotIn("maximum-scale=1.0", body)

        # Pastikan bug https://mailto: sudah hilang di /resume
        resume_html = self.client.get("/resume").data.decode("utf-8")
        self.assertNotIn("https://mailto:", resume_html)
        self.assertIn("mailto:hello@danielsetiawan.com", resume_html)
        # Pastikan urutan kronologis experience menempatkan Current Co sebelum Old Co
        self.assertLess(resume_html.index("Current Co"), resume_html.index("Old Co"))

        # Pastikan parameter lang tidak valid jatuh ke default tanpa mutasi global dict
        orig_bio = web_app.RESUME_TEXTS["id"]["bio"]
        resp_bad_lang = self.client.get("/resume?lang=<script>alert(1)</script>")
        self.assertEqual(resp_bad_lang.status_code, 200)
        self.assertNotIn("<script>alert(1)</script>", resp_bad_lang.data.decode("utf-8"))
        self.assertEqual(web_app.RESUME_TEXTS["id"]["bio"], orig_bio)

        # Robots, Sitemap & Custom 404 (HTML vs JSON)
        self.assertEqual(self.client.get("/robots.txt").status_code, 200)
        sitemap = self.client.get("/sitemap.xml")
        self.assertEqual(sitemap.status_code, 200)
        self.assertIn(b"/contact", sitemap.data)

        r404_html = self.client.get("/halaman-tidak-ada")
        self.assertEqual(r404_html.status_code, 404)
        self.assertNotIn(b"Traceback", r404_html.data)

        r404_json = self.client.get("/api/not-found", headers={"Accept": "application/json"})
        self.assertEqual(r404_json.status_code, 404)
        self.assertEqual(r404_json.get_json()["status"], "error")

    # ==================== 2. AUTH, CSRF, BRUTE FORCE & PASSWORD POLICY ====================
    def test_unauthenticated_admin_access_blocked(self):
        self.assertEqual(self.client.get("/admin/dashboard").status_code, 302)
        self.assertEqual(self.client.get("/admin/get-data/experience/1").status_code, 302)
        self.assertEqual(
            self.client.post("/admin/update-bio", data={"bio_id": "x", "bio_en": "y"}).status_code,
            403,
        )
        self.assertEqual(self.client.post("/admin/experience/delete/1").status_code, 403)

    def test_login_csrf_brute_force_and_sqli_defense(self):
        # Login tanpa CSRF ditolak (redirect kembali ke login)
        resp_no_csrf = self.client.post(
            "/admin/login", data={"username": "admin", "password": "StrongPass!2026"}
        )
        self.assertEqual(resp_no_csrf.status_code, 302)
        self.assertIn("/admin/login", resp_no_csrf.location)

        page = self.client.get("/admin/login")
        token = self._extract_csrf(page.data)

        # Input kosong -> 400
        self.assertEqual(
            self.client.post(
                "/admin/login", data={"username": "", "password": "", "csrf_token": token}
            ).status_code,
            400,
        )

        # SQL injection attempt pada username
        resp_sqli = self.client.post(
            "/admin/login",
            data={
                "username": "' OR 1=1; DROP TABLE admin_user;--",
                "password": "x",
                "csrf_token": token,
            },
        )
        self.assertEqual(resp_sqli.status_code, 401)
        with self.app.app_context():
            self.assertEqual(web_app.AdminUser.query.count(), 1)

        # 4 kegagalan lagi -> total 5 kegagalan dalam 15 menit -> percobaan ke-6 dikunci 429
        for _ in range(4):
            r = self.client.post(
                "/admin/login",
                data={"username": "admin", "password": "WrongPassword", "csrf_token": token},
            )
            self.assertEqual(r.status_code, 401)

        locked = self.client.post(
            "/admin/login",
            data={"username": "admin", "password": "StrongPass!2026", "csrf_token": token},
        )
        self.assertEqual(locked.status_code, 429)

    def test_logout_requires_post_and_csrf_and_change_password_policy(self):
        login_resp = self._login_admin()
        self.assertEqual(login_resp.status_code, 302)
        self.assertIn("/admin/dashboard", login_resp.location)

        # Legacy duplicate admin routes redirect cleanly ke dashboard
        self.assertEqual(self.client.get("/admin/edit-content").status_code, 302)
        self.assertEqual(self.client.get("/admin/edit-showcase").status_code, 302)

        dash = self.client.get("/admin/dashboard")
        self.assertEqual(dash.status_code, 200)
        self.assertIn("no-store", dash.headers.get("Cache-Control", ""))
        csrf = self._extract_csrf(dash.data)

        # GET /admin/logout harus 405 (anti logout-CSRF)
        self.assertEqual(self.client.get("/admin/logout").status_code, 405)

        # Password lemah ditolak
        for weak in [
            "short1!A",
            "alllowercase123!",
            "ALLUPPERCASE123!",
            "NoDigitsHere!!!!",
            "NoSymbolsHere123",
        ]:
            res = self.client.post(
                "/admin/change-password",
                headers={"X-CSRFToken": csrf},
                data={
                    "current_password": "StrongPass!2026",
                    "new_password": weak,
                    "confirm_password": weak,
                },
            )
            self.assertEqual(res.status_code, 400, f"Weak password unexpectedly accepted: {weak}")

        # Password sama dengan lama -> 400
        same = self.client.post(
            "/admin/change-password",
            headers={"X-CSRFToken": csrf},
            data={
                "current_password": "StrongPass!2026",
                "new_password": "StrongPass!2026",
                "confirm_password": "StrongPass!2026",
            },
        )
        self.assertEqual(same.status_code, 400)

        # Password kuat berhasil
        ok = self.client.post(
            "/admin/change-password",
            headers={"X-CSRFToken": csrf},
            data={
                "current_password": "StrongPass!2026",
                "new_password": "NewUltraStrong#2026",
                "confirm_password": "NewUltraStrong#2026",
            },
        )
        self.assertEqual(ok.status_code, 200)

        # Logout via POST + CSRF berhasil
        out = self.client.post("/admin/logout", data={"csrf_token": csrf})
        self.assertEqual(out.status_code, 302)
        self.assertEqual(self.client.get("/admin/dashboard").status_code, 302)

        # Login dengan password baru berhasil
        relogin = self._login_admin("admin", "NewUltraStrong#2026")
        self.assertEqual(relogin.status_code, 302)
        self.assertIn("/admin/dashboard", relogin.location)

    # ==================== 3. CONTACT FORM, TURNSTILE FAIL-CLOSED, RATE LIMIT ====================
    def test_contact_validation_turnstile_and_rate_limit(self):
        page = self.client.get("/contact")
        csrf = self._extract_csrf(page.data)

        # Tanpa CSRF -> 403
        r_no_csrf = self.client.post(
            "/contact/submit",
            data={"name": "A", "email": "a@b.com", "subject": "Hi", "message": "Hello"},
        )
        self.assertEqual(r_no_csrf.status_code, 403)

        # Email tidak valid, field spasi saja, header injection, over-length -> 400
        bad_payloads = [
            {"name": "   ", "email": "a@b.com", "subject": "Hi", "message": "Hello"},
            {"name": "Test", "email": "bad-email", "subject": "Hi", "message": "Hello"},
            {"name": "Test", "email": "a@b.com\r\nBcc:evil@x.com", "subject": "Hi", "message": "Hello"},
            {"name": "A" * 101, "email": "a@b.com", "subject": "Hi", "message": "Hello"},
            {"name": "Test", "email": "a@b.com", "subject": "S" * 151, "message": "Hello"},
            {"name": "Test", "email": "a@b.com", "subject": "Hi", "message": "M" * 5001},
        ]
        for payload in bad_payloads:
            r = self.client.post("/contact/submit", headers={"X-CSRFToken": csrf}, data=payload)
            self.assertEqual(r.status_code, 400, f"Unexpectedly accepted contact payload: {payload}")

        # Uji Turnstile FAIL-CLOSED saat TURNSTILE_ENABLED=True (mendukung TURNSTILE_SECRET maupun TURNSTILE_SECRET_KEY)
        self.app.config["TURNSTILE_ENABLED"] = True
        with patch.dict(os.environ, {"TURNSTILE_SECRET": "dummy-secret-key"}, clear=False):
            r_no_tok = self.client.post(
                "/contact/submit",
                headers={"X-CSRFToken": csrf},
                data={"name": "Test", "email": "a@b.com", "subject": "Hi", "message": "Hello"},
            )
            self.assertEqual(r_no_tok.status_code, 400)

            with patch("app.requests.post", side_effect=RuntimeError("network down")):
                r_err = self.client.post(
                    "/contact/submit",
                    headers={"X-CSRFToken": csrf},
                    data={
                        "name": "Test",
                        "email": "a@b.com",
                        "subject": "Hi",
                        "message": "Hello",
                        "cf-turnstile-response": "tok",
                    },
                )
                self.assertEqual(r_err.status_code, 503)

        self.app.config["TURNSTILE_ENABLED"] = False

        # 5 kiriman valid (termasuk Unicode & karakter HTML) -> OK, ke-6 -> 429 rate limited
        with patch("app.send_email_notification", return_value=True):
            for i in range(5):
                r_ok = self.client.post(
                    "/contact/submit",
                    headers={"X-CSRFToken": csrf},
                    data={
                        "name": f"Visitor 日本語 {i}",
                        "email": f"v{i}@example.com",
                        "subject": "Inquiry & Collab 🚀",
                        "message": "Hello <script>alert(1)</script>",
                    },
                )
                self.assertEqual(r_ok.status_code, 200)

            r_limited = self.client.post(
                "/contact/submit",
                headers={"X-CSRFToken": csrf},
                data={
                    "name": "Spammer",
                    "email": "spam@example.com",
                    "subject": "Spam",
                    "message": "Spam!",
                },
            )
            self.assertEqual(r_limited.status_code, 429)

    # ==================== 4. CMS CRUD, BUG FIXES, & UNICODE EDGE CASES ====================
    def test_cms_crud_and_bug_fixes(self):
        self._login_admin()
        dash = self.client.get("/admin/dashboard")
        csrf = self._extract_csrf(dash.data)

        # Bio update dengan backtick, ${}, HTML via /admin/profile/save
        bio_payload = "Bio `test` ${1+1} <script>alert(1)</script>"
        r_bio = self.client.post(
            "/admin/profile/save",
            headers={"X-CSRFToken": csrf},
            data={"bio_id": bio_payload, "bio_en": "English bio"},
        )
        self.assertEqual(r_bio.status_code, 200)
        home_html = self.client.get("/").data.decode("utf-8")
        self.assertNotIn("<script>alert(1)</script>", home_html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", home_html)

        # Experience edge cases: end_date < start_date ditolak 400
        r_bad_dates = self.client.post(
            "/admin/experience/save",
            headers={"X-CSRFToken": csrf},
            data={
                "company": "PT Test",
                "tech_stack": "Python",
                "title_id": "Lead",
                "title_en": "Lead",
                "description_id": "Desc",
                "description_en": "Desc",
                "start_date": "2025-05-01",
                "end_date": "2024-01-01",
            },
        )
        self.assertEqual(r_bad_dates.status_code, 400)

        # Experience edit & delete lengkap
        r_exp_edit = self.client.post(
            "/admin/experience/save",
            headers={"X-CSRFToken": csrf},
            data={
                "id": "1",
                "company": "Updated Co",
                "tech_stack": "Python, Flask",
                "title_id": "Senior Dev",
                "title_en": "Senior Dev",
                "description_id": "Updated desc",
                "description_en": "Updated desc",
                "start_date": "01/02/2020",
                "end_date": "2022-12-31",
            },
        )
        self.assertEqual(r_exp_edit.status_code, 200)
        exp_json = self.client.get("/admin/get-data/experience/1").get_json()
        self.assertEqual(exp_json["company"], "Updated Co")
        self.assertEqual(exp_json["start_date"], "2020-02-01")

        # Skill bilingual: name_en dikembalikan & tidak hilang
        skill_data = self.client.get("/admin/get-data/skill/1").get_json()
        self.assertEqual(skill_data["name_en"], "Vinyl Sticker Printing")
        r_bad_skill = self.client.post(
            "/admin/skill/save", headers={"X-CSRFToken": csrf}, data={"category": "", "name_id": ""}
        )
        self.assertEqual(r_bad_skill.status_code, 400)

        # ID bukan angka -> 404
        self.assertEqual(self.client.get("/admin/get-data/experience/notanint").status_code, 404)

        # Achievement invalid type -> 400; invalid ID -> 404
        r_bad_ach = self.client.post(
            "/admin/achievement/save",
            headers={"X-CSRFToken": csrf},
            data={
                "type": "invalid_type",
                "text_id": "X",
                "text_en": "X",
                "subtext_id": "Y",
                "subtext_en": "Y",
            },
        )
        self.assertEqual(r_bad_ach.status_code, 400)

        r_missing_ach = self.client.post(
            "/admin/achievement/save",
            headers={"X-CSRFToken": csrf},
            data={
                "id": "99999",
                "type": "award",
                "text_id": "X",
                "text_en": "X",
                "subtext_id": "Y",
                "subtext_en": "Y",
            },
        )
        self.assertEqual(r_missing_ach.status_code, 404)

        # Seed starter projects idempotent (dipanggil 2x tidak menggandakan)
        r_seed1 = self.client.post("/admin/showcase/seed-starter", headers={"X-CSRFToken": csrf})
        r_seed2 = self.client.post("/admin/showcase/seed-starter", headers={"X-CSRFToken": csrf})
        self.assertEqual(r_seed1.status_code, 200)
        self.assertEqual(r_seed2.status_code, 200)
        with self.app.app_context():
            self.assertEqual(web_app.WebProject.query.count(), 3)

    # ==================== 5. SHOWCASE URL, XSS & FILE UPLOAD SECURITY ====================
    def test_showcase_url_xss_and_file_upload_security(self):
        self._login_admin()
        dash = self.client.get("/admin/dashboard")
        csrf = self._extract_csrf(dash.data)

        # 1. URL skema berbahaya (javascript:, data:) harus ditolak 400
        for bad_url in ["javascript:alert(1)", "data:text/html,<script>alert(1)</script>", "vbscript:msgbox(1)"]:
            r = self.client.post(
                "/admin/showcase/web/save",
                headers={"X-CSRFToken": csrf},
                data={
                    "title": "Bad URL App",
                    "category": "Web App",
                    "tech_stack": "Flask",
                    "challenge_id": "A",
                    "challenge_en": "A",
                    "live_url": bad_url,
                },
            )
            self.assertEqual(r.status_code, 400, f"Dangerous URL accepted: {bad_url}")

        # 2. Upload file non-foto (PHP disamarkan jadi .jpg) -> DITOLAK 400!
        r_fake_img = self.client.post(
            "/admin/showcase/web/save",
            headers={"X-CSRFToken": csrf},
            content_type="multipart/form-data",
            data={
                "title": "Fake Img",
                "category": "Web App",
                "tech_stack": "Flask",
                "challenge_id": "A",
                "challenge_en": "A",
                "image_file": (io.BytesIO(b"<?php system($_GET['c']); ?>"), "shell.jpg"),
            },
        )
        self.assertEqual(r_fake_img.status_code, 400)

        # 3. Upload SVG / file kosong / polyglot / mismatch ekstensi -> DITOLAK 400!
        bad_uploads = [
            (b"<svg onload=alert(1)></svg>", "xss.svg"),
            (b"", "empty.png"),
            (VALID_MINIMAL_PNG + b"<script>alert(1)</script>", "poly.png"),
            (VALID_MINIMAL_PNG, "actually_png.jpg"),
        ]
        for content, fname in bad_uploads:
            r = self.client.post(
                "/admin/showcase/web/save",
                headers={"X-CSRFToken": csrf},
                content_type="multipart/form-data",
                data={
                    "title": "Bad Upload",
                    "category": "Web App",
                    "tech_stack": "Flask",
                    "challenge_id": "A",
                    "challenge_en": "A",
                    "image_file": (io.BytesIO(content), fname),
                },
            )
            self.assertEqual(r.status_code, 400, f"Bad upload accepted: {fname}")

        # 4. Upload file > 5 MB -> DITOLAK 413 Payload Too Large!
        r_huge = self.client.post(
            "/admin/showcase/web/save",
            headers={"X-CSRFToken": csrf},
            content_type="multipart/form-data",
            data={
                "title": "Huge File",
                "category": "Web App",
                "tech_stack": "Flask",
                "challenge_id": "A",
                "challenge_en": "A",
                "image_file": (io.BytesIO(VALID_MINIMAL_PNG + (b"\x00" * (5 * 1024 * 1024 + 1024))), "huge.png"),
            },
        )
        self.assertEqual(r_huge.status_code, 413)

        # 5. Upload PNG asli + path traversal filename + karakter XSS pada metadata
        r_valid = self.client.post(
            "/admin/showcase/web/save",
            headers={"X-CSRFToken": csrf},
            content_type="multipart/form-data",
            data={
                "title": "App ' onload='alert(1) <script>x</script>",
                "category": "AI' onclick='alert(1)",
                "is_featured": "on",
                "tech_stack": "Python, Flask",
                "challenge_id": "Tantangan",
                "challenge_en": "Challenge",
                "live_url": "https://example.com/demo",
                "github_url": "https://github.com/scarlet-azure",
                "image_file": (io.BytesIO(VALID_MINIMAL_PNG), "../../etc/passwd.png"),
            },
        )
        self.assertEqual(r_valid.status_code, 200)

        with self.app.app_context():
            proj = web_app.WebProject.query.first()
            self.assertIsNotNone(proj)
            self.assertTrue(proj.is_featured)
            self.assertTrue(proj.image_filename.startswith("web_"))
            self.assertNotIn("..", proj.image_filename)
            first_file = os.path.join(TEST_UPLOAD_DIR, proj.image_filename)
            self.assertTrue(os.path.isfile(first_file))
            proj_id = proj.id

        # Render /showcase -> bebas unescaped XSS & iframe punya sandbox
        shw_html = self.client.get("/showcase").data.decode("utf-8")
        self.assertNotIn("<script>x</script>", shw_html)
        self.assertNotIn("onclick=\"filterProjects", shw_html)
        self.assertNotIn("onclick=\"openPreviewModal", shw_html)
        self.assertIn(
            'sandbox="allow-scripts allow-same-origin allow-forms allow-popups allow-popups-to-escape-sandbox"',
            shw_html,
        )

        # Replace gambar saat edit -> gambar lama otomatis terhapus!
        r_replace = self.client.post(
            "/admin/showcase/web/save",
            headers={"X-CSRFToken": csrf},
            content_type="multipart/form-data",
            data={
                "id": str(proj_id),
                "title": "Updated App",
                "category": "AI & Language",
                "is_featured": "on",
                "tech_stack": "Python",
                "challenge_id": "T",
                "challenge_en": "C",
                "image_file": (io.BytesIO(VALID_MINIMAL_PNG), "new_thumb.png"),
            },
        )
        self.assertEqual(r_replace.status_code, 200)
        self.assertFalse(os.path.exists(first_file))
        with self.app.app_context():
            second_file = os.path.join(TEST_UPLOAD_DIR, web_app.db.session.get(web_app.WebProject, proj_id).image_filename)
            self.assertTrue(os.path.isfile(second_file))

        # Hapus proyek -> file kedua juga terhapus bersih!
        r_del = self.client.post(f"/admin/showcase/web/delete/{proj_id}", headers={"X-CSRFToken": csrf})
        self.assertEqual(r_del.status_code, 200)
        self.assertFalse(os.path.exists(second_file))

    # ==================== 6. ANTI-BOT, CLICK RATE LIMIT, SSRF & CLEANUP ====================
    def test_bot_filtering_click_rate_limit_ssrf_and_cleanup(self):
        # Spoofed X-Forwarded-For traversal tidak boleh dipakai ke outbound URL
        self.assertEqual(web_app.get_visitor_location("../../secret?x=1"), "Invalid IP")
        self.assertEqual(web_app.get_visitor_location("127.0.0.1"), "Localhost / Private Network")
        self.assertEqual(web_app.get_visitor_location("10.0.0.5"), "Localhost / Private Network")

        # Bot UA ditolak oleh click tracker & tidak dicatat di PageView
        r_bot_click = self.client.post(
            "/api/track-click",
            json={"button": "github"},
            headers={"User-Agent": "Go-http-client/2.0"},
        )
        self.assertEqual(r_bot_click.status_code, 403)

        # Invalid button -> 400
        self.assertEqual(
            self.client.post(
                "/api/track-click", json={"button": "hacked"}, headers={"User-Agent": self.browser_ua}
            ).status_code,
            400,
        )

        # 20 valid clicks -> 200, ke-21 -> 429
        for _ in range(20):
            r = self.client.post(
                "/api/track-click", json={"button": "github"}, headers={"User-Agent": self.browser_ua}
            )
            self.assertEqual(r.status_code, 200)
        self.assertEqual(
            self.client.post(
                "/api/track-click", json={"button": "github"}, headers={"User-Agent": self.browser_ua}
            ).status_code,
            429,
        )

        self.client.get("/", headers={"User-Agent": "curl/8.7.1"})
        self.client.get("/.env", headers={"User-Agent": self.browser_ua})
        with self.app.app_context():
            self.assertEqual(web_app.PageView.query.count(), 0)

        # Browser asli ke / tercatat 1 kali (dedup 5 menit)
        self.client.get("/", headers={"User-Agent": self.browser_ua})
        self.client.get("/", headers={"User-Agent": self.browser_ua})
        with self.app.app_context():
            self.assertEqual(web_app.PageView.query.count(), 1)
            web_app.db.session.add(
                web_app.PageView(
                    page_url="/.env", user_agent="", ip_address="1.2.3.4", location="Unknown"
                )
            )
            web_app.db.session.commit()
            self.assertEqual(web_app.PageView.query.count(), 2)

        self._login_admin()
        csrf = self._extract_csrf(self.client.get("/admin/dashboard").data)
        r_clean = self.client.post("/admin/analytics/cleanup", headers={"X-CSRFToken": csrf})
        self.assertEqual(r_clean.status_code, 200)
        with self.app.app_context():
            self.assertEqual(web_app.PageView.query.count(), 1)

    # ==================== 7. P0/P1 PRODUCT, SEO, PRINT CV, & DEPLOY ASSETS ====================
    def test_p0_p1_features_seo_metrics_print_and_contact_routing(self):
        import json

        # JSON-LD & Impact Metrics di Homepage & Resume (ID & EN)
        for path in ["/", "/resume"]:
            html_id = self.client.get(path).data.decode("utf-8")
            m = re.search(r'<script type="application/ld\+json">(.*?)</script>', html_id, re.S)
            self.assertIsNotNone(m, f"JSON-LD missing on {path}")
            ld = json.loads(m.group(1))
            self.assertEqual(ld["@type"], "Person")
            self.assertEqual(ld["name"], "Daniel Setiawan")
            self.assertEqual(ld["worksFor"]["name"], "Surya Abadi Printing")
            self.assertIn("10+ Thn", html_id)
            self.assertIn("Rp 2M+", html_id)
            self.assertIn("/static/js/theme.js", html_id)
            self.assertIn("skip-link", html_id)

            html_en = self.client.get(f"{path}?lang=en").data.decode("utf-8")
            self.assertIn("10+ Yrs", html_en)
            self.assertIn("Rp 2B+", html_en)

        # Resume memiliki tombol Download CV PDF & mode.css memiliki @media print
        resume_html = self.client.get("/resume").data.decode("utf-8")
        self.assertIn("window.print()", resume_html)
        css_resp = self.client.get("/static/css/mode.css")
        self.assertEqual(css_resp.status_code, 200)
        self.assertIn(b"@media print", css_resp.data)
        self.assertEqual(self.client.get("/static/js/theme.js").status_code, 200)

        # Contact category routing + sanitasi kategori tidak valid
        contact_page = self.client.get("/contact")
        csrf = self._extract_csrf(contact_page.data)
        self.assertIn(b"suryaabadiprinting.com", contact_page.data)

        with patch("app.send_email_notification", return_value=True):
            r_print = self.client.post(
                "/contact/submit",
                headers={"X-CSRFToken": csrf},
                data={
                    "category": "printing",
                    "name": "Budi",
                    "email": "budi@example.com",
                    "subject": "Order Stiker Vinyl 5000 pcs",
                    "message": "Mohon penawaran harga.",
                },
            )
            self.assertEqual(r_print.status_code, 200)

            r_bad_cat = self.client.post(
                "/contact/submit",
                headers={"X-CSRFToken": csrf},
                data={
                    "category": "<script>evil</script>",
                    "name": "Ani",
                    "email": "ani@example.com",
                    "subject": "Halo",
                    "message": "Tes kategori invalid",
                },
            )
            self.assertEqual(r_bad_cat.status_code, 200)

        with self.app.app_context():
            msgs = web_app.ContactMessage.query.order_by(web_app.ContactMessage.id.asc()).all()
            self.assertEqual(msgs[0].subject, "[Surya Abadi Printing] Order Stiker Vinyl 5000 pcs")
            self.assertEqual(msgs[1].subject, "Halo")

        # Cek keberadaan & konfigurasi aman Dockerfile, docker-compose.yml, dan template Nginx
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(repo_root, "Dockerfile"), "r", encoding="utf-8") as fh:
            dockerfile = fh.read()
        self.assertIn("USER appuser", dockerfile)
        self.assertIn("HEALTHCHECK", dockerfile)

        with open(os.path.join(repo_root, "docker-compose.yml"), "r", encoding="utf-8") as fh:
            compose = fh.read()
        self.assertIn("127.0.0.1:8100:8100", compose)
        self.assertIn("mem_limit:", compose)

        with open(
            os.path.join(repo_root, "deploy", "nginx-danielsetiawan-cloudpanel.conf"),
            "r",
            encoding="utf-8",
        ) as fh:
            nginx_conf = fh.read()
        self.assertIn("server_name danielsetiawan.com www.danielsetiawan.com;", nginx_conf)
        self.assertIn("location ~ /\\.(?!well-known)", nginx_conf)

    # ==================== 8. P2/P3: CASE STUDIES, NOTES BLOG, BOOKING & JSON EXPORT ====================
    def test_p2_p3_case_studies_notes_booking_and_export(self):
        import json

        # Export JSON harus ditolak jika belum login
        self.assertEqual(self.client.get("/admin/export-json").status_code, 302)

        self._login_admin()
        csrf = self._extract_csrf(self.client.get("/admin/dashboard").data)

        # 1. Buat proyek web dengan Markdown Solution & Impact (termasuk percobaan XSS)
        r_proj = self.client.post(
            "/admin/showcase/web/save",
            headers={"X-CSRFToken": csrf},
            data={
                "title": "AI Vision Translator",
                "category": "AI & Language",
                "is_featured": "on",
                "tech_stack": "Python, Flask, Gemini",
                "challenge_id": "Menerjemahkan menu foto cepat.",
                "challenge_en": "Fast photo menu translation.",
                "solution_id": "## Arsitektur\n- Pakai **Flask** + `Gemini`\n<script>alert(1)</script>",
                "solution_en": "## Architecture\n- Uses **Flask** + `Gemini`",
                "impact_id": "Mempercepat pembacaan menu 5x.",
                "impact_en": "5x faster menu reading.",
                "live_url": "https://vision.danielsetiawan.com",
            },
        )
        self.assertEqual(r_proj.status_code, 200)

        detail_resp = self.client.get("/showcase/ai-vision-translator")
        self.assertEqual(detail_resp.status_code, 200)
        detail_html = detail_resp.data.decode("utf-8")
        self.assertIn("Arsitektur", detail_html)
        self.assertIn("<strong", detail_html)
        self.assertNotIn("<script>alert(1)</script>", detail_html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", detail_html)
        self.assertEqual(self.client.get("/showcase/slug-tidak-ada").status_code, 404)

        # 2. Buat artikel Notes (Published + Draft) dengan uji Markdown XSS
        r_note_pub = self.client.post(
            "/admin/note/save",
            headers={"X-CSRFToken": csrf},
            data={
                "category": "Operations",
                "title_id": "Efisiensi Cetak Stiker dengan Data",
                "title_en": "Sticker Printing Efficiency with Data",
                "summary_id": "Cara menekan biaya operasional 15%.",
                "summary_en": "How to reduce operational cost by 15%.",
                "content_id": "## Langkah\n- Analisis **KPI** harian\n```python\nprint('ok')\n```\n<img src=x onerror=alert(1)>",
                "content_en": "## Steps\n- Daily **KPI** analysis",
                "is_published": "on",
            },
        )
        self.assertEqual(r_note_pub.status_code, 200)

        r_note_draft = self.client.post(
            "/admin/note/save",
            headers={"X-CSRFToken": csrf},
            data={
                "category": "Engineering",
                "slug": "secret-draft-note",
                "title_id": "Draft Rahasia",
                "title_en": "Secret Draft",
                "summary_id": "Belum rilis",
                "summary_en": "Not released",
                "content_id": "Isi draft",
                "content_en": "Draft body",
            },
        )
        self.assertEqual(r_note_draft.status_code, 200)

        notes_list = self.client.get("/notes")
        self.assertEqual(notes_list.status_code, 200)
        self.assertIn(b"Efisiensi Cetak Stiker dengan Data", notes_list.data)
        self.assertNotIn(b"Draft Rahasia", notes_list.data)

        # Draft tidak boleh bisa diakses publik (404)
        self.assertEqual(self.client.get("/notes/secret-draft-note").status_code, 404)

        # Artikel published tampil aman & bebas XSS + masuk sitemap.xml
        pub_resp = self.client.get("/notes/sticker-printing-efficiency-with-data")
        self.assertEqual(pub_resp.status_code, 200)
        pub_html = pub_resp.data.decode("utf-8")
        self.assertNotIn("<img src=x onerror=alert(1)>", pub_html)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", pub_html)
        self.assertIn("BlogPosting", pub_html)

        sitemap_xml = self.client.get("/sitemap.xml").data.decode("utf-8")
        self.assertIn("/showcase/ai-vision-translator", sitemap_xml)
        self.assertIn("/notes/sticker-printing-efficiency-with-data", sitemap_xml)
        self.assertNotIn("secret-draft-note", sitemap_xml)

        # 3. Uji BOOKING_URL di /contact (valid https tampil, skema javascript: ditolak)
        self.app.config["BOOKING_URL"] = "https://cal.com/danielsetiawan/15min"
        c_ok = self.client.get("/contact").data.decode("utf-8")
        self.assertIn("https://cal.com/danielsetiawan/15min", c_ok)

        self.app.config["BOOKING_URL"] = "javascript:alert(1)"
        c_bad = self.client.get("/contact").data.decode("utf-8")
        self.assertNotIn("javascript:alert(1)", c_bad)
        self.app.config["BOOKING_URL"] = ""

        # 4. Uji Export Backup JSON CMS (valid JSON, tanpa password_hash / ip_address)
        exp_resp = self.client.get("/admin/export-json")
        self.assertEqual(exp_resp.status_code, 200)
        self.assertIn("attachment; filename=", exp_resp.headers.get("Content-Disposition", ""))
        raw_json = exp_resp.data.decode("utf-8")
        self.assertNotIn("password_hash", raw_json)
        self.assertNotIn("ip_address", raw_json)
        exported = json.loads(raw_json)
        self.assertEqual(exported["site"], "danielsetiawan.com")
        self.assertEqual(len(exported["web_projects"]), 1)
        self.assertEqual(len(exported["notes"]), 2)

    # ==================== 9. CLOUDFLARE TURNSTILE EXISTING-WIDGET VERIFICATION ====================
    def test_turnstile_existing_widget_action_hostname_and_replay(self):
        from unittest.mock import MagicMock

        contact_page = self.client.get("/contact")
        contact_html = contact_page.data.decode("utf-8")
        self.assertIn('data-sitekey="0x4AAAAAAD0LM9HHwL8_4Afh"', contact_html)
        self.assertIn('data-action="contact_submit"', contact_html)
        csrf = self._extract_csrf(contact_page.data)

        self.app.config["TURNSTILE_ENABLED"] = True
        base_form = {
            "name": "Daniel",
            "email": "daniel@example.com",
            "subject": "Turnstile Test",
            "message": "Testing Turnstile end-to-end.",
        }

        with patch.dict(os.environ, {"TURNSTILE_SECRET_KEY": "test-turnstile-secret"}, clear=False), patch(
            "app.send_email_notification", return_value=True
        ):
            # 1. Valid token -> 200 OK
            ok_resp = MagicMock()
            ok_resp.json.return_value = {
                "success": True,
                "action": "contact_submit",
                "hostname": "danielsetiawan.com",
            }
            with patch("app.requests.post", return_value=ok_resp) as mock_post:
                r_ok = self.client.post(
                    "/contact/submit",
                    headers={"X-CSRFToken": csrf},
                    data={**base_form, "cf-turnstile-response": "valid-token-123"},
                )
                self.assertEqual(r_ok.status_code, 200)
                sent_data = mock_post.call_args.kwargs["data"]
                self.assertIn("idempotency_key", sent_data)
                self.assertEqual(sent_data["secret"], "test-turnstile-secret")

            # 2. Replay same token (Cloudflare returns timeout-or-duplicate) -> 400
            replay_resp = MagicMock()
            replay_resp.json.return_value = {
                "success": False,
                "error-codes": ["timeout-or-duplicate"],
            }
            with patch("app.requests.post", return_value=replay_resp):
                r_replay = self.client.post(
                    "/contact/submit",
                    headers={"X-CSRFToken": csrf},
                    data={**base_form, "cf-turnstile-response": "valid-token-123"},
                )
                self.assertEqual(r_replay.status_code, 400)

            # 3. Action mismatch -> 400
            bad_action = MagicMock()
            bad_action.json.return_value = {
                "success": True,
                "action": "wrong_action",
                "hostname": "danielsetiawan.com",
            }
            with patch("app.requests.post", return_value=bad_action):
                r_act = self.client.post(
                    "/contact/submit",
                    headers={"X-CSRFToken": csrf},
                    data={**base_form, "cf-turnstile-response": "tok-2"},
                )
                self.assertEqual(r_act.status_code, 400)

            # 4. Hostname mismatch -> 400
            bad_host = MagicMock()
            bad_host.json.return_value = {
                "success": True,
                "action": "contact_submit",
                "hostname": "evil.example.com",
            }
            with patch("app.requests.post", return_value=bad_host):
                r_host = self.client.post(
                    "/contact/submit",
                    headers={"X-CSRFToken": csrf},
                    data={**base_form, "cf-turnstile-response": "tok-3"},
                )
                self.assertEqual(r_host.status_code, 400)

            # 5. Oversized token (>2048 chars) -> 400
            r_big = self.client.post(
                "/contact/submit",
                headers={"X-CSRFToken": csrf},
                data={**base_form, "cf-turnstile-response": "x" * 2050},
            )
            self.assertEqual(r_big.status_code, 400)

        self.app.config["TURNSTILE_ENABLED"] = False

    # ==================== 12. AUTO AI NOTES (ADMIN UI + CLI CRON) ====================
    def test_ai_note_generator_admin_and_cli(self):
        from unittest.mock import MagicMock

        # 1. Unauthenticated: tanpa CSRF -> 403; dengan CSRF -> redirect 302 ke login
        r_unauth_nocsrf = self.client.post("/admin/note/generate", json={"topic": "Test"})
        self.assertEqual(r_unauth_nocsrf.status_code, 403)
        pub_csrf = self._extract_csrf(self.client.get("/admin/login").data)
        r_unauth = self.client.post(
            "/admin/note/generate",
            headers={"X-CSRFToken": pub_csrf},
            json={"topic": "Test"},
        )
        self.assertEqual(r_unauth.status_code, 302)

        self._login_admin()
        dash = self.client.get("/admin/dashboard")
        csrf = self._extract_csrf(dash.data)

        # 2. Tanpa CSRF -> 403
        r_no_csrf = self.client.post("/admin/note/generate", json={"topic": "Test"})
        self.assertEqual(r_no_csrf.status_code, 403)

        # 3. Topik kosong -> 400
        r_empty = self.client.post(
            "/admin/note/generate",
            headers={"X-CSRFToken": csrf},
            json={"topic": "   "},
        )
        self.assertEqual(r_empty.status_code, 400)

        # 4. GEMINI_API_KEY kosong -> 503
        with patch.dict(os.environ, {"GEMINI_API_KEY": ""}, clear=False):
            r_nokey = self.client.post(
                "/admin/note/generate",
                headers={"X-CSRFToken": csrf},
                json={"topic": "QC Warna CMYK"},
            )
            self.assertEqual(r_nokey.status_code, 503)

        # 5. Mock Gemini API sukses -> 200 + API key dikirim via header x-goog-api-key (bukan URL)
        fake_ai_json = (
            '{"title_id":"QC Warna CMYK","title_en":"CMYK Color QC",'
            '"summary_id":"Ringkasan ID","summary_en":"Summary EN",'
            '"content_id":"## Langkah\\n- Cek profil ICC","content_en":"## Steps\\n- Check ICC profile"}'
        )
        fake_resp = MagicMock()
        fake_resp.status_code = 200
        fake_resp.json.return_value = {
            "candidates": [{"content": {"parts": [{"text": fake_ai_json}]}}]
        }

        with patch.dict(os.environ, {"GEMINI_API_KEY": "test-gemini-key"}, clear=False):
            with patch("app.requests.post", return_value=fake_resp) as mock_post:
                r_ok = self.client.post(
                    "/admin/note/generate",
                    headers={"X-CSRFToken": csrf},
                    json={"topic": "QC Warna CMYK", "category": "Operations"},
                )
                self.assertEqual(r_ok.status_code, 200)
                body = r_ok.get_json()
                self.assertEqual(body["status"], "success")
                self.assertEqual(body["data"]["title_id"], "QC Warna CMYK")
                self.assertEqual(body["data"]["title_en"], "CMYK Color QC")
                self.assertEqual(body["data"]["category"], "Operations")
                called_url = mock_post.call_args.args[0]
                called_headers = mock_post.call_args.kwargs["headers"]
                self.assertNotIn("test-gemini-key", called_url)
                self.assertEqual(called_headers.get("x-goog-api-key"), "test-gemini-key")

            # 6. CLI generate-ai-note (default Draft) & --publish (auto-topic pool)
            runner = self.app.test_cli_runner()
            with patch("app.requests.post", return_value=fake_resp):
                res_draft = runner.invoke(args=["generate-ai-note", "--topic", "QC Warna CMYK"])
                self.assertEqual(res_draft.exit_code, 0, res_draft.output)
                self.assertIn("OK [DRAFT]", res_draft.output)

                res_pub = runner.invoke(args=["generate-ai-note", "--publish"])
                self.assertEqual(res_pub.exit_code, 0, res_pub.output)
                self.assertIn("OK [PUBLISHED]", res_pub.output)

            import app as app_mod
            with self.app.app_context():
                draft_post = app_mod.NotePost.query.filter_by(is_published=False).first()
                pub_post = app_mod.NotePost.query.filter_by(is_published=True, title_id="QC Warna CMYK").first()
                self.assertIsNotNone(draft_post)
                self.assertIsNotNone(pub_post)


if __name__ == "__main__":
    unittest.main(verbosity=2)
