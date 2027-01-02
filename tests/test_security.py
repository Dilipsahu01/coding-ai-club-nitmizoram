# Copyright (c) 2026 Coding & AI Club, NIT Mizoram. All Rights Reserved.
import hashlib
import os
import re
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

from werkzeug.security import generate_password_hash

from app import app, get_client_ip, limiter
import data
import google_sheets


class TestSecurityHardening(unittest.TestCase):
    """Security regression tests covering input validation, bypasses, rate limits, and sheet guards."""

    def setUp(self):
        app.config['TESTING'] = True
        limiter.reset()
        self.client = app.test_client()

    @patch('google_sheets.background_sync_worker')
    def test_register_rejects_closed_or_arbitrary_event_and_system_sheets(self, mock_sync):
        base_payload = {
            'name': 'TEST STUDENT',
            'roll': 'BT24CS028',
            'email': 'student@nitmz.ac.in',
            'phone': '9876543210',
            'branch': 'Computer Science & Engineering',
            'degree': 'B.Tech',
            'year': '2nd Year',
            'skills': 'Python',
        }
        for idx, bad_event in enumerate((
            'Issued_Certificates',
            'Certificate_Configs',
            'Club_Registrations_2026',
            "Hackathon' or name != 'x",
            'Innovaite 2026',  # closed in data.EVENT_DATA
            'NonExistentEvent',
            '',
        )):
            with self.subTest(event=bad_event):
                payload = dict(base_payload, eventName=bad_event)
                res = self.client.post(
                    '/register',
                    data=payload,
                    headers={'X-Real-IP': f'198.51.100.{10 + idx}'},
                )
                self.assertEqual(res.status_code, 400)
                mock_sync.assert_not_called()

    @patch('google_sheets.background_sync_team_worker')
    def test_team_register_respects_closed_event(self, mock_team_sync):
        orig = data.TEAM_EVENTS['innovaite-idea-pitching'].get('registration_open')
        data.TEAM_EVENTS['innovaite-idea-pitching']['registration_open'] = False
        try:
            get_res = self.client.get('/register/innovaite-idea-pitching')
            self.assertEqual(get_res.status_code, 403)

            post_res = self.client.post('/register/innovaite-idea-pitching', data={
                'team_name': 'TEST TEAM',
                'members_count': '1',
                'l_name': 'LEADER',
                'l_roll': 'BT24CS001',
                'l_email': 'leader@nitmz.ac.in',
                'l_phone': '9876543210',
            })
            self.assertEqual(post_res.status_code, 403)
            mock_team_sync.assert_not_called()
        finally:
            if orig is None:
                data.TEAM_EVENTS['innovaite-idea-pitching'].pop('registration_open', None)
            else:
                data.TEAM_EVENTS['innovaite-idea-pitching']['registration_open'] = orig

    def test_drive_query_escaping_and_system_sheet_guard(self):
        escaped = google_sheets._escape_drive_query_value("test' or '\\admin")
        self.assertIn("\\'", escaped)
        self.assertIn("\\\\", escaped)
        self.assertNotIn("test'", escaped)

        with patch.dict(os.environ, {'GOOGLE_DRIVE_FOLDER_ID': 'folder123'}, clear=True):
            for sys_sheet in ('Issued_Certificates', 'Certificate_Configs'):
                res = google_sheets.sync_registration_to_folder(
                    'TEST', 'BT24CS028', 'a@nitmz.ac.in', '9876543210',
                    'CSE', 'B.Tech', '2nd Year', sys_sheet, 'Python', '127.0.0.1'
                )
                self.assertEqual(res.get('status'), 'error')

    def test_get_client_ip_resists_xff_spoofing(self):
        with app.test_request_context('/', headers={'X-Forwarded-For': '1.2.3.4, 203.0.113.42'}):
            self.assertEqual(get_client_ip(), '203.0.113.42')

        with app.test_request_context('/', headers={
            'X-Forwarded-For': '1.2.3.4, 203.0.113.42',
            'X-Real-IP': '198.51.100.7',
        }):
            self.assertEqual(get_client_ip(), '198.51.100.7')

        with app.test_request_context('/', headers={
            'X-Forwarded-For': '1.2.3.4, 203.0.113.42',
            'X-Vercel-Forwarded-For': '192.0.2.55',
        }):
            self.assertEqual(get_client_ip(), '192.0.2.55')

    @patch('google_sheets.background_dynamic_sync_worker')
    def test_dynamic_form_enforces_required_fields_and_formats(self, mock_dyn_sync):
        # Empty required field
        res_empty = self.client.post('/apply/club-join', data={
            'full_name': '',
            'roll_number': 'BT24CS010',
            'email_address': 'a@nitmz.ac.in',
            'phone_number': '9876543210',
            'branch': 'CSE',
            'degree_programme': 'B.Tech',
            'academic_year': '1st Year',
            'why_do_you_want_to_join': 'Coding',
        }, headers={'X-Real-IP': '198.51.100.21'})
        self.assertEqual(res_empty.status_code, 400)
        mock_dyn_sync.assert_not_called()

        # Invalid email format
        res_bad_email = self.client.post('/apply/club-join', data={
            'full_name': 'TEST USER',
            'roll_number': 'BT24CS010',
            'email_address': 'not-an-email',
            'phone_number': '9876543210',
            'branch': 'CSE',
            'degree_programme': 'B.Tech',
            'academic_year': '1st Year',
            'why_do_you_want_to_join': 'Coding',
        }, headers={'X-Real-IP': '198.51.100.22'})
        self.assertEqual(res_bad_email.status_code, 400)
        mock_dyn_sync.assert_not_called()

    @patch('google_sheets.background_sync_worker')
    def test_register_validates_email_roll_and_phone_server_side(self, mock_sync):
        evt = data.EVENT_DATA[0]
        orig_open = evt.get('registration_open')
        evt['registration_open'] = True
        try:
            res_bad = self.client.post('/register', data={
                'name': 'TEST USER',
                'roll': 'INVALID ROLL WITH SPACES!!',
                'email': 'bad-email',
                'phone': '123',
                'branch': 'CSE',
                'degree': 'B.Tech',
                'year': '1st Year',
                'eventName': evt['title'],
                'skills': 'Python',
            }, headers={'X-Real-IP': '198.51.100.30'})
            self.assertEqual(res_bad.status_code, 400)
            mock_sync.assert_not_called()
        finally:
            evt['registration_open'] = orig_open

    @patch('google_sheets.lookup_issued_certificate', return_value=None)
    def test_verify_route_is_rate_limited(self, _mock_lookup):
        hit_429 = False
        for idx in range(25):
            r = self.client.post(
                '/verify',
                data={'cert_id': f'INVALID-{idx}'},
                headers={'X-Real-IP': '198.51.100.99'},
            )
            if r.status_code == 429:
                hit_429 = True
                break
        self.assertTrue(hit_429, "POST /verify must enforce rate limiting against enumeration")

    @patch('google_sheets.save_certificate_config')
    def test_admin_save_config_validates_sheet_and_template_ids(self, mock_save):
        os.environ['ADMIN_USERNAME'] = 'clubadmin'
        os.environ['ADMIN_PASSWORD_HASH'] = generate_password_hash('StrongClubPass!2027')
        try:
            login_page = self.client.get('/admin/login')
            m = re.search(r'name="csrf_token"\s+value="([^"]+)"', login_page.data.decode())
            csrf = m.group(1)

            with patch('google_sheets.list_event_sheets', return_value=[]), \
                 patch('google_sheets.get_certificate_configs', return_value={}), \
                 patch('google_sheets.list_drive_templates', return_value=[]):
                self.client.post('/admin/login', data={
                    'csrf_token': csrf, 'username': 'clubadmin', 'password': 'StrongClubPass!2027'
                })
                admin_html = self.client.get('/admin').data.decode()

            m2 = re.search(r'const CSRF_TOKEN = "([^"]+)"', admin_html)
            self.assertIsNotNone(m2)
            admin_csrf = m2.group(1)

            bad_res = self.client.post(
                '/admin/api/save-config',
                json={
                    'event_title': 'Test Event',
                    'sheet_id': '../bad',
                    'template_file_id': 'local:../secret.py',
                },
                headers={'X-CSRF-Token': admin_csrf},
            )
            self.assertEqual(bad_res.status_code, 400)
            mock_save.assert_not_called()
        finally:
            os.environ.pop('ADMIN_USERNAME', None)
            os.environ.pop('ADMIN_PASSWORD_HASH', None)

    def test_concurrent_registration_duplicate_check_is_serialized(self):
        fake_sheet = MagicMock()
        rows = [['Timestamp', 'IP', 'Full Name', 'Roll Number']]

        def fake_col_values(col_idx):
            time.sleep(0.05)
            return [r[col_idx - 1] for r in rows]

        def fake_append_row(row, **kwargs):
            rows.append(row)

        fake_sheet.col_values.side_effect = fake_col_values
        fake_sheet.row_values.return_value = rows[0]
        fake_sheet.append_row.side_effect = fake_append_row

        fake_ss = MagicMock()
        fake_ss.sheet1 = fake_sheet
        fake_gspread = MagicMock()
        fake_gspread.open_by_key.return_value = fake_ss
        fake_drive = MagicMock()

        orig_cache = dict(google_sheets._spreadsheet_cache)
        google_sheets._spreadsheet_cache['Race Test Event'] = 'sheet_race_123'
        google_sheets._headers_initialized.add('sheet_race_123')
        results = []
        try:
            with patch.dict(os.environ, {
                'GOOGLE_DRIVE_FOLDER_ID': 'folder123',
                'GOOGLE_CLIENT_EMAIL': 'svc@example.com',
                'GOOGLE_PRIVATE_KEY': 'key',
            }), patch('google_sheets.get_google_clients', return_value=(fake_gspread, fake_drive)):
                def worker():
                    results.append(google_sheets.sync_registration_to_folder(
                        'STUDENT', 'BT24CS077', 's@nitmz.ac.in', '9876543210',
                        'CSE', 'B.Tech', '2nd Year', 'Race Test Event', 'Python', '127.0.0.1'
                    ))

                t1 = threading.Thread(target=worker)
                t2 = threading.Thread(target=worker)
                t1.start()
                t2.start()
                t1.join()
                t2.join()
        finally:
            google_sheets._spreadsheet_cache.clear()
            google_sheets._spreadsheet_cache.update(orig_cache)

        statuses = sorted(r.get('status') for r in results)
        self.assertEqual(statuses, ['duplicate', 'success'])

    def test_issued_cert_id_uses_keyed_hmac(self):
        fake_sheet = MagicMock()
        fake_sheet.get_all_values.return_value = [['cert_id', 'student_name', 'roll', 'event_title']]
        with patch('google_sheets._get_or_create_system_sheet', return_value=fake_sheet), \
             patch.dict(os.environ, {'FLASK_SECRET_KEY': 'test-hmac-secret-key'}):
            rec = google_sheets.record_or_get_issued_certificate(
                'sih-2026', 'SIH 2026', 'DILIP SAHU', 'BT24CS028', 'Participant', 'January 1, 2027'
            )
        unsalted = hashlib.sha256(b'sih-2026:BT24CS028').hexdigest()[:6].upper()
        self.assertNotIn(unsalted, rec['cert_id'])
        self.assertRegex(rec['cert_id'], r'^CERT-\d{4}-SIH202-[0-9A-F]{8}$')

    def test_csp_includes_hardened_directives(self):
        res = self.client.get('/')
        csp = res.headers.get('Content-Security-Policy', '')
        self.assertIn("object-src 'none'", csp)
        self.assertIn("base-uri 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)


if __name__ == '__main__':
    unittest.main()
