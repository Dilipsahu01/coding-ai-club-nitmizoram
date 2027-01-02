# Copyright (c) 2026 Coding & AI Club, NIT Mizoram. All Rights Reserved.
import io
import json
import os
import unittest
from pypdf import PdfReader

from app import app
import data
from certificates import DEFAULT_LAYOUT, render_certificate_pdf


class TestSmokeSuite(unittest.TestCase):
    """End-to-end smoke tests against real files, templates, assets, and routes."""

    def setUp(self):
        app.config['TESTING'] = True
        self.client = app.test_client()
        self.root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))

    def test_real_sih2026_certificate_pdf_generation(self):
        tpl_path = os.path.join(self.root_dir, 'static', 'certificates', 'SIH2026.jpg')
        self.assertTrue(os.path.isfile(tpl_path), "SIH2026.jpg template missing in static/certificates/")

        with open(tpl_path, 'rb') as f:
            tpl_bytes = f.read()

        pdf_bytes = render_certificate_pdf(
            tpl_bytes,
            'image/jpeg',
            DEFAULT_LAYOUT,
            {
                'name': 'SMOKE TEST STUDENT',
                'roll': 'BT24CS028',
                'event_title': 'SIH 2026',
                'cert_id': 'CERT-2027-SIH2026-SMOKE1',
                'issue_date': 'January 1, 2027',
            },
            'https://coding-ai-club-nitmizoram.vercel.app/verify/CERT-2027-SIH2026-SMOKE1',
        )

        self.assertTrue(pdf_bytes.startswith(b'%PDF'))
        self.assertGreater(len(pdf_bytes), 10_000)
        self.assertLess(len(pdf_bytes), 1_500_000)

        reader = PdfReader(io.BytesIO(pdf_bytes))
        self.assertEqual(len(reader.pages), 1)

    def test_all_data_images_exist_on_disk(self):
        for event in data.EVENT_DATA:
            img = event.get('image', '')
            if img and not img.startswith('http'):
                full = os.path.join(self.root_dir, 'static', img)
                self.assertTrue(os.path.isfile(full), f"Missing event image: {full}")

        for group in data.TEAM_DATA.values():
            for member in group:
                img = member.get('image', '')
                if img and not img.startswith('http'):
                    full = os.path.join(self.root_dir, 'static', img)
                    self.assertTrue(os.path.isfile(full), f"Missing team image: {full}")

    def test_deployment_and_security_configs(self):
        vercel_path = os.path.join(self.root_dir, 'vercel.json')
        with open(vercel_path, 'r', encoding='utf-8') as f:
            vcfg = json.load(f)
        self.assertEqual(vcfg.get('regions'), ['bom1'])
        self.assertIs(vcfg.get('git', {}).get('deploymentEnabled'), False)

        style_headers = [
            h.get('headers', [])
            for h in vcfg.get('headers', [])
            if h.get('source') == '/static/style.css'
        ]
        self.assertTrue(style_headers, "vercel.json must define explicit Cache-Control for /static/style.css")
        style_cc = next(
            (hdr.get('value', '') for hdr in style_headers[-1] if hdr.get('key') == 'Cache-Control'),
            '',
        )
        self.assertNotIn('immutable', style_cc)

        robots_path = os.path.join(self.root_dir, 'robots.txt')
        with open(robots_path, 'r', encoding='utf-8') as f:
            self.assertIn('Disallow: /admin/', f.read())

        codeowners_path = os.path.join(self.root_dir, '.github', 'CODEOWNERS')
        with open(codeowners_path, 'r', encoding='utf-8') as f:
            self.assertIn('@coding-ai-club-nitmz', f.read())

    def test_public_and_security_smoke_routes(self):
        from app import get_style_version

        home = self.client.get('/')
        self.assertEqual(home.status_code, 200)
        self.assertIn(b'clubLoader', home.data)
        self.assertIn(b'id="clubLoader" class="club-loader-overlay" aria-hidden="true" hidden', home.data)
        self.assertIn(f'/static/style.css?v={get_style_version()}'.encode('utf-8'), home.data)
        self.assertIn(b'club-select', home.data)

        cert_page = self.client.get('/certificate')
        self.assertEqual(cert_page.status_code, 200)
        self.assertIn(b'Download Event Certificate', cert_page.data)

        portal_page = self.client.get('/portal')
        self.assertEqual(portal_page.status_code, 200)
        self.assertNotIn(b'certificate templates', portal_page.data)
        self.assertNotIn(b'participant mailings', portal_page.data)

        style_path = os.path.join(self.root_dir, 'static', 'style.css')
        with open(style_path, 'r', encoding='utf-8') as f:
            css_text = f.read()
        self.assertIn('.contact-form button[type="submit"]', css_text)
        self.assertNotIn('.contact-form button {', css_text)

        admin_redirect = self.client.get('/admin')
        self.assertEqual(admin_redirect.status_code, 302)

        traversal = self.client.get('/admin/api/template/..%2Fapp.py')
        self.assertIn(traversal.status_code, (400, 401, 404))


if __name__ == '__main__':
    unittest.main()
