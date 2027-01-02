# Copyright (c) 2026 Coding & AI Club, NIT Mizoram. All Rights Reserved.
import socket

# --- IPv4 Workaround for College Network Timeout Issues ---
# Forces Python to use IPv4 instead of IPv6 to prevent Google API timeouts
old_getaddrinfo = socket.getaddrinfo
def new_getaddrinfo(*args, **kwargs):
    responses = old_getaddrinfo(*args, **kwargs)
    ipv4_responses = [res for res in responses if res[0] == socket.AF_INET]
    return ipv4_responses if ipv4_responses else responses
socket.getaddrinfo = new_getaddrinfo

from flask import Flask, render_template, send_from_directory, request, redirect, Response, session, jsonify, send_file, url_for
from flask_limiter import Limiter
from flask_talisman import Talisman
from werkzeug.security import check_password_hash
from functools import wraps
import os
import io
import hmac
import hashlib
import secrets
import importlib
import time
import re
import data
from urllib.parse import quote
from datetime import datetime, timezone, timedelta
from dotenv import load_dotenv

# IST Timezone Helper (NIT Mizoram is in IST, while Vercel servers run in UTC)
IST = timezone(timedelta(hours=5, minutes=30))

def get_ist_now():
    return datetime.now(IST).replace(tzinfo=None)

_IP_RE = re.compile(r'^[0-9a-fA-F:.]+$')
_VALID_ROLL_RE = re.compile(r'^[A-Za-z0-9/_-]{3,24}$')
_VALID_EMAIL_RE = re.compile(r'^[^@\s<>]{1,64}@[^@\s<>]{1,190}\.[^@\s<>]{2,32}$')
_VALID_SHEET_ID_RE = re.compile(r'^[A-Za-z0-9_-]{10,128}$')
_VALID_TEMPLATE_ID_RE = re.compile(r'^(local:)?[A-Za-z0-9._-]{3,128}$')
_VALID_SLUG_RE = re.compile(r'^[a-z0-9-]{2,80}$')
_VALID_HEX_COLOR_RE = re.compile(r'^#[0-9a-fA-F]{6}$')


def _clean_text(value, max_len=200):
    return str(value or '').strip()[:max_len]


def _mask_email(email):
    if '@' not in (email or ''):
        return '***'
    local, domain = email.split('@', 1)
    return f"{local[:2]}***@{domain}"


def _sanitize_layout(raw_layout):
    if not isinstance(raw_layout, dict):
        return {}
    clean = {}
    for key in ('name', 'roll', 'event_title', 'cert_id', 'issue_date', 'qr_code'):
        item = raw_layout.get(key)
        if not isinstance(item, dict):
            continue
        entry = {}
        if 'enabled' in item:
            entry['enabled'] = bool(item['enabled'])
        for coord in ('x', 'y'):
            if coord in item:
                try:
                    entry[coord] = max(0.0, min(100.0, float(item[coord])))
                except (TypeError, ValueError):
                    pass
        if 'size' in item:
            try:
                max_sz = 40.0 if key == 'qr_code' else 160.0
                entry['size'] = max(4.0, min(max_sz, float(item['size'])))
            except (TypeError, ValueError):
                pass
        if isinstance(item.get('color'), str) and _VALID_HEX_COLOR_RE.match(item['color'].strip()):
            entry['color'] = item['color'].strip()
        if item.get('font') in ('sans', 'serif', 'mono', 'devanagari'):
            entry['font'] = item['font']
        if item.get('style') in ('bold', 'normal', 'italic'):
            entry['style'] = item['style']
        if item.get('align') in ('left', 'center', 'right'):
            entry['align'] = item['align']
        if item.get('case') in ('upper', 'title', 'asis'):
            entry['case'] = item['case']
        clean[key] = entry
    return clean


def get_client_ip():
    """Extracts client IP using trusted proxy headers and ignoring spoofed XFF prefixes."""
    for hdr in ('X-Vercel-Forwarded-For', 'X-Real-IP'):
        val = (request.headers.get(hdr) or '').strip()
        if val and _IP_RE.match(val):
            return val
    xff = request.headers.get('X-Forwarded-For', '')
    if xff:
        for part in reversed(xff.split(',')):
            candidate = part.strip()
            if candidate and _IP_RE.match(candidate):
                return candidate
    return request.remote_addr or 'unknown'

# Load environment variables
load_dotenv()


template_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), 'templates'))
app = Flask(__name__, template_folder=template_dir)
_secret_key = os.environ.get('FLASK_SECRET_KEY')
if not _secret_key:
    if os.environ.get('VERCEL') == '1':
        app.logger.critical("FLASK_SECRET_KEY is not configured in Vercel production!")
    _secret_key = os.urandom(24)
app.secret_key = _secret_key
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=(os.environ.get('VERCEL') == '1'),
    PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
    MAX_CONTENT_LENGTH=8 * 1024 * 1024,
)

# Initialize Security Headers (Talisman)
csp = {
    'default-src': ["'self'"],
    'script-src': ["'self'", "'unsafe-inline'"],
    'style-src': ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
    'font-src': ["'self'", "https://fonts.gstatic.com"],
    'img-src': ["'self'", "data:", "blob:", "https://ui-avatars.com"],
    'object-src': ["'none'"],
    'base-uri': ["'self'"],
    'frame-ancestors': ["'none'"],
}
talisman = Talisman(app, content_security_policy=csp, force_https=False)

# Initialize Rate Limiting
limiter = Limiter(
    get_client_ip,
    app=app,
    default_limits=["100 per minute"],
    storage_uri=os.environ.get('RATELIMIT_STORAGE_URI', 'memory://')
)

# Initialize data modification time tracker
last_data_mtime = os.path.getmtime(os.path.join(app.root_path, 'data.py'))

@app.before_request
def reload_data_if_modified():
    # In Vercel serverless containers, code is immutable; bypass disk stat I/O
    if os.environ.get('VERCEL') == '1':
        return
    global last_data_mtime
    try:
        data_path = os.path.join(app.root_path, 'data.py')
        mtime = os.path.getmtime(data_path)
        if mtime != last_data_mtime:
            importlib.reload(data)
            last_data_mtime = mtime
            time_diff = time.time() - mtime
            threshold = data.SYSTEM_CONFIG.get("data_reload_threshold_seconds", 180)
            was_updated_in_last_threshold = time_diff < threshold
            print(f"data.py reloaded dynamically! Updated in last {threshold}s: {was_updated_in_last_threshold}")
    except Exception as e:
        print(f"Failed to dynamically reload data.py: {e}")

_style_version_cache = {"mtime": None, "version": "1"}


def get_style_version():
    """Return a short SHA-256 hash of static/style.css for cache busting."""
    if os.environ.get('VERCEL') == '1' and _style_version_cache["mtime"] is not None:
        return _style_version_cache["version"]
    style_path = os.path.join(app.root_path, 'static', 'style.css')
    try:
        mtime = os.path.getmtime(style_path)
        if _style_version_cache["mtime"] == mtime:
            return _style_version_cache["version"]
        with open(style_path, 'rb') as f:
            digest = hashlib.sha256(f.read()).hexdigest()[:12]
        _style_version_cache["mtime"] = mtime
        _style_version_cache["version"] = digest
        return digest
    except OSError:
        return _style_version_cache["version"]


# Context processor makes 'global_data' available in every template
@app.context_processor
def inject_global_data():
    return dict(
        global_data=data.GLOBAL_DATA,
        common_dropdowns=data.COMMON_DROPDOWNS,
        stats_data=data.STATS_DATA,
        now=get_ist_now(),
        is_vercel=(os.environ.get('VERCEL') == '1'),
        style_version=get_style_version(),
    )

# Configure caching based on request type: prevent caching for dynamic templates in development, but cache in production
@app.after_request
def add_header(response):
    # Dynamic and time-sensitive routes must never be cached by CDN or browser
    is_dynamic = (
        request.path == '/attendance' or 
        request.path.startswith('/apply/') or 
        request.path.startswith('/register') or
        request.path.startswith('/admin') or
        request.path.startswith('/certificate') or
        request.path.startswith('/verify')
    )
    
    # Check if the request is for a static asset
    is_static = (
        request.endpoint == 'static' or 
        request.path.startswith('/static/') or 
        request.path.endswith(('.css', '.js', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.webp', '.woff', '.woff2', '.ttf'))
    )
    
    # Check if running in production on Vercel
    is_vercel = os.environ.get('VERCEL') == '1'
    
    if is_dynamic:
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    elif is_static:
        # Cache static files in the browser (configured in data.py)
        cache_age = data.SYSTEM_CONFIG.get("static_cache_max_age", 180)
        response.headers["Cache-Control"] = f"public, max-age={cache_age}, must-revalidate"
        response.headers.pop("Pragma", None)
        response.headers.pop("Expires", None)
    elif is_vercel:
        # In production on Vercel, cache static informational HTML pages at Vercel's global CDN Edge
        response.headers["Cache-Control"] = "public, max-age=300, s-maxage=31536000, stale-while-revalidate=86400"
        response.headers.pop("Pragma", None)
        response.headers.pop("Expires", None)
    else:
        # During local development, force browser to reload dynamic templates without caching
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    return response

@app.route('/')
def index():
    # Only show 'featured' notices on the home page
    featured_notices = [n for n in data.ANNOUNCEMENTS if n.get('featured')]
    return render_template('index.html', notices=featured_notices, home=data.HOME_DATA)

@app.route('/notices')
def notices():
    return render_template('notices.html', notices=data.ANNOUNCEMENTS)

@app.route('/notices/<id>')
def notice_detail(id):
    notice = next((n for n in data.ANNOUNCEMENTS if n['id'] == id), None)
    if notice:
        return render_template('notice_detail.html', notice=notice)
    return render_template('404.html'), 404

@app.route('/about')
def about():
    return render_template('about.html', about=data.ABOUT_DATA)

@app.route('/events')
def events():
    return render_template('events.html', events=data.EVENT_DATA)

@app.route('/teams')
def teams():
    return render_template('teams.html', 
                           mentors=data.TEAM_DATA.get('mentors', []), 
                           core=data.TEAM_DATA.get('core', []),
                           coordinators=data.TEAM_DATA.get('coordinators', []),
                           achievements=data.ACHIEVEMENTS_DATA)

@app.route('/projects')
def projects():
    return render_template('projects.html', projects=data.PROJECT_DATA)

@app.route('/resources')
def resources():
    return render_template('resources.html', resources=data.RESOURCE_DATA)

@app.route('/portal')
def portal():
    return render_template('portal.html')

@app.route('/collaborate')
def collaborate():
    return render_template('collaborate.html', collaborate=data.COLLABORATE_DATA)

@app.route('/contact')
def contact():
    return render_template('contact.html', contact=data.CONTACT_PAGE_DATA)

@app.route('/join')
def join():
    return render_template('join.html', join_data=data.JOIN_PAGE_DATA)

@app.route('/register', methods=['GET', 'POST'])
@limiter.limit("5 per minute", error_message="You are submitting too fast. Please wait a minute before trying again.")
def register():
    if request.method == 'POST':
        name = _clean_text(request.form.get('name', ''), 120).upper()
        roll = _clean_text(request.form.get('roll', ''), 24).upper()
        email = _clean_text(request.form.get('email', ''), 254).lower()
        
        # Format phone number
        phone = _clean_text(request.form.get('phone', ''), 32)
        phone = re.sub(r'\D', '', phone)
        if len(phone) >= 12 and phone.startswith('91'):
            phone = phone[2:]
        elif len(phone) >= 11 and phone.startswith('0'):
            phone = phone[1:]
        phone = phone[:10]
        
        branch = _clean_text(request.form.get('branch', ''), 100).upper()
        degree = _clean_text(request.form.get('degree', ''), 50).upper()
        year = _clean_text(request.form.get('year', ''), 50).upper()
        event_name = _clean_text(request.form.get('eventName', ''), 150) # Don't uppercase event name because it's used for file matching
        skills = _clean_text(request.form.get('skills', ''), 500).upper()
        
        if not name or not roll or not email or not phone:
            return render_template('register_error.html', name=name, event_name=event_name, error_msg="Missing required fields. Please fill out the form completely.")

        event_data = next((e for e in data.EVENT_DATA if e.get('title') == event_name), None)
        if not event_data or not event_data.get('registration_open'):
            return render_template('register_error.html', name=name, event_name=event_name, error_msg="Registration for this event is not currently open."), 400

        if not _VALID_ROLL_RE.match(roll) or not _VALID_EMAIL_RE.match(email) or len(phone) < 7:
            return render_template('register_error.html', name=name, event_name=event_name, error_msg="Invalid Roll Number, Email, or Phone Number format."), 400
        
        # Capture the user's IP Address (handles Vercel/Cloudflare proxies too)
        ip_address = get_client_ip()
        
        app.logger.info(
            f"EVENT REGISTRATION BACKUP: roll={roll}, email={_mask_email(email)}, event={event_name}"
        )
        
        # Import lazily to prevent loading heavy Google client libraries during cold start
        from google_sheets import background_sync_worker
        res = background_sync_worker(name, roll, email, phone, branch, degree, year, event_name, skills, ip_address)
        
        whatsapp_link = event_data.get('whatsapp_group_link')
        whatsapp_text = event_data.get('whatsapp_group_text', 'Join Whatsapp Group')
        
        if res and res.get("status") == "success":
            return render_template('register_success.html', name=name, event_name=event_name, whatsapp_link=whatsapp_link, whatsapp_text=whatsapp_text)
        elif res and res.get("status") == "duplicate":
            return render_template('register_duplicate.html', name=name, event_name=event_name)
        else:
            error_msg = res.get("message", "A network or server error occurred.") if res else "A network or server error occurred."
            return render_template('register_error.html', name=name, event_name=event_name, error_msg=error_msg)
    
    return render_template('register.html', events=data.EVENT_DATA)

def process_team_registration(request, event_title):
    if request.method == 'POST':
        ip_address = get_client_ip()
        
        team_name = _clean_text(request.form.get('team_name', ''), 120).upper()
        track = _clean_text(request.form.get('track', ''), 80)
        
        l_name = _clean_text(request.form.get('l_name', ''), 120).upper()
        l_roll = _clean_text(request.form.get('l_roll', ''), 24).upper()
        l_email = _clean_text(request.form.get('l_email', ''), 254).lower()

        l_phone = _clean_text(request.form.get('l_phone', ''), 32)
        l_phone = re.sub(r'\D', '', l_phone)
        if len(l_phone) >= 12 and l_phone.startswith('91'): l_phone = l_phone[2:]
        elif len(l_phone) >= 11 and l_phone.startswith('0'): l_phone = l_phone[1:]
        l_phone = l_phone[:10]

        if not team_name or not l_name or not l_roll or not l_email or not l_phone:
            return render_template('register_error.html', name=l_name, event_name=event_title, error_msg="Missing required fields for the Team Leader. Please fill out the form completely.")

        if not _VALID_ROLL_RE.match(l_roll) or not _VALID_EMAIL_RE.match(l_email) or len(l_phone) < 7:
            return render_template('register_error.html', name=l_name, event_name=event_title, error_msg="Invalid Team Leader Roll Number, Email, or Phone Number."), 400

        m2_name = _clean_text(request.form.get('m2_name', ''), 120).upper()
        m2_roll = _clean_text(request.form.get('m2_roll', ''), 24).upper()
        m2_email = _clean_text(request.form.get('m2_email', ''), 254).lower()
        
        m3_name = _clean_text(request.form.get('m3_name', ''), 120).upper()
        m3_roll = _clean_text(request.form.get('m3_roll', ''), 24).upper()
        m3_email = _clean_text(request.form.get('m3_email', ''), 254).lower()
        
        m4_name = _clean_text(request.form.get('m4_name', ''), 120).upper()
        m4_roll = _clean_text(request.form.get('m4_roll', ''), 24).upper()
        m4_email = _clean_text(request.form.get('m4_email', ''), 254).lower()

        try:
            members_count = max(1, min(4, int(request.form.get('members_count', '1'))))
        except ValueError:
            members_count = 1

        if members_count >= 2 and (not m2_name or not m2_roll or not m2_email):
            return render_template('register_error.html', name=l_name, event_name=event_title, error_msg="Missing required fields for Member 2. Please fill out the form completely.")
        if members_count >= 3 and (not m3_name or not m3_roll or not m3_email):
            return render_template('register_error.html', name=l_name, event_name=event_title, error_msg="Missing required fields for Member 3. Please fill out the form completely.")
        if members_count >= 4 and (not m4_name or not m4_roll or not m4_email):
            return render_template('register_error.html', name=l_name, event_name=event_title, error_msg="Missing required fields for Member 4. Please fill out the form completely.")

        for idx, (m_roll, m_email) in enumerate(((m2_roll, m2_email), (m3_roll, m3_email), (m4_roll, m4_email)), start=2):
            if members_count >= idx and (not _VALID_ROLL_RE.match(m_roll) or not _VALID_EMAIL_RE.match(m_email)):
                return render_template('register_error.html', name=l_name, event_name=event_title, error_msg=f"Invalid Roll Number or Email format for Member {idx}."), 400

        # Check for duplicate roll numbers within the submitted team
        team_rolls = [r for r in [l_roll, m2_roll, m3_roll, m4_roll] if r.strip()]
        if len(team_rolls) != len(set(team_rolls)):
            return render_template('register_error.html', name=l_name, event_name=event_title, error_msg="Duplicate roll numbers found within the team. Each member must have a unique enrollment number.")

        # Import locally to avoid circular dependency issues at top level
        from google_sheets import background_sync_team_worker
        
        res = background_sync_team_worker(
            ip_address, event_title, team_name, track, 
            l_name, l_roll, l_email, l_phone, 
            m2_name, m2_roll, m2_email, 
            m3_name, m3_roll, m3_email, 
            m4_name, m4_roll, m4_email
        )
        
        if res and res.get("status") == "success":
            return render_template('register_success.html', name=l_name, event_name=event_title)
        elif res and res.get("status") == "duplicate":
            return render_template('register_duplicate.html', name=l_name, event_name=event_title, duplicate_msg=res.get("message"))
        else:
            error_msg = res.get("message", "A network or server error occurred.") if res else "A network or server error occurred."
            return render_template('register_error.html', name=l_name, event_name=event_title, error_msg=error_msg)

@app.route('/register/<event_id>', methods=['GET', 'POST'])
@limiter.limit("5 per minute", error_message="You are submitting too fast. Please wait a minute before trying again.")
def register_team_event(event_id):
    team_event = data.TEAM_EVENTS.get(event_id)
    if not team_event:
        return render_template('404.html'), 404
        
    event_title = team_event["title"]
    form_type = team_event["form_type"]

    if team_event.get("registration_open") is False:
        return render_template('register_error.html', name="User", event_name=event_title, error_msg="Registration for this event is currently closed."), 403

    deadline_str = team_event.get('registration_deadline')
    if deadline_str:
        deadline = datetime.strptime(deadline_str, "%Y-%m-%d %H:%M:%S")
        if get_ist_now() > deadline:
            return render_template('register_error.html', name="User", event_name=event_title, error_msg="Registration for this event has closed."), 403
    
    if request.method == 'POST':
        return process_team_registration(request, event_title)
        
    return render_template('register_team.html', form_type=form_type, event_title=event_title, submit_url=f'/register/{event_id}')

@app.route('/apply/<form_id>', methods=['GET', 'POST'])
@limiter.limit("5 per minute", error_message="You are submitting too fast. Please wait a minute before trying again.")
def apply_form(form_id):
    form_data = data.DYNAMIC_FORMS.get(form_id)
    if not form_data:
        return render_template('404.html'), 404
    
    # Check registration deadline
    deadline_str = form_data.get('registration_deadline')
    if deadline_str:
        deadline = datetime.strptime(deadline_str, "%Y-%m-%d %H:%M:%S")
        if get_ist_now() > deadline:
            return render_template('register_error.html', name="User", event_name=form_data['title'], error_msg="Registration for this event has closed. The deadline was " + deadline.strftime("%d %b %Y, %I:%M %p") + ".")
        
    redirect_url = form_data.get('redirect_url')
    if redirect_url:
        return redirect(redirect_url, code=302)

    if request.method == 'POST':
        submission = {}
        for field in form_data['fields']:
            is_required = field.endswith('-comp')
            base_name = field.replace('-comp', '')
            safe_name = base_name.lower().replace(' ', '_').replace('?', '').replace('-', '_').replace('&', 'and').replace('/', '_')
            val = _clean_text(request.form.get(safe_name, ''), 1000)
            if is_required and not val:
                return render_template('register_error.html', name="User", event_name=form_data['title'], error_msg=f"Missing required field: {base_name}."), 400
            lower_name = base_name.lower()
            if val and 'email' in lower_name and not _VALID_EMAIL_RE.match(val):
                return render_template('register_error.html', name="User", event_name=form_data['title'], error_msg="Please enter a valid email address."), 400
            if val and 'roll' in lower_name and not _VALID_ROLL_RE.match(val):
                return render_template('register_error.html', name="User", event_name=form_data['title'], error_msg="Please enter a valid Roll Number."), 400
            submission[base_name] = val
            
        ip_address = get_client_ip()
            
        from google_sheets import background_dynamic_sync_worker
        res = background_dynamic_sync_worker(form_id, form_data, submission, ip_address)
        
        # Try to find a name field to display in the success page
        name_val = "User"
        for key in submission:
            if 'name' in key.lower():
                name_val = submission[key]
                break
        if name_val == "User" and submission:
            name_val = list(submission.values())[0]
            
        event_name = form_data['title']
        
        whatsapp_link = form_data.get('whatsapp_group_link')
        whatsapp_text = form_data.get('whatsapp_group_text', 'Join Whatsapp Group')
        
        if res and res.get("status") == "success":
            return render_template('register_success.html', name=name_val, event_name=event_name, whatsapp_link=whatsapp_link, whatsapp_text=whatsapp_text)
        elif res and res.get("status") == "duplicate":
            duplicate_msg = res.get("message", "You have already registered.")
            return render_template('register_duplicate.html', name=name_val, event_name=event_name, duplicate_msg=duplicate_msg)
        else:
            error_msg = res.get("message", "A network or server error occurred.") if res else "A network or server error occurred."
            return render_template('register_error.html', name=name_val, event_name=event_name, error_msg=error_msg)
            
    return render_template('dynamic_form.html', form_id=form_id, form_data=form_data)





@app.route('/attendance', methods=['GET', 'POST'])
@limiter.limit("10 per minute", error_message="You are submitting too fast. Please wait a minute before trying again.")
def attendance():
    att_config = data.ATTENDANCE_CONFIG
    
    # Check time window using Indian Standard Time (IST)
    now = get_ist_now()
    start_str = att_config.get('start_time')
    end_str = att_config.get('end_time')
    
    time_open = True
    if start_str and end_str:
        start_time = datetime.strptime(start_str, "%Y-%m-%d %H:%M:%S")
        end_time = datetime.strptime(end_str, "%Y-%m-%d %H:%M:%S")
        if now < start_time or now > end_time:
            time_open = False
    
    if request.method == 'POST' and time_open:
        roll = request.form.get('roll', '').strip().upper()
        
        if not roll:
            return render_template('attendance.html', att_config=att_config, time_open=time_open, error="Please enter your Roll Number.")
        
        from google_sheets import background_attendance_worker
        res = background_attendance_worker(roll, att_config)
        
        if res and res["status"] == "success":
            return render_template('attendance.html', att_config=att_config, time_open=time_open, success=True, student_name=res.get("name", roll))
        elif res and res["status"] == "already_marked":
            return render_template('attendance.html', att_config=att_config, time_open=time_open, already_marked=True, student_name=res.get("name", roll))
        elif res and res["status"] == "not_registered":
            return render_template('attendance.html', att_config=att_config, time_open=time_open, not_registered=True)
        else:
            error_msg = res.get("message", "An unexpected error occurred.") if res else "An unexpected error occurred."
            return render_template('attendance.html', att_config=att_config, time_open=time_open, error=error_msg)
    
    return render_template('attendance.html', att_config=att_config, time_open=time_open)


@app.route('/verify', methods=['GET', 'POST'])
@limiter.limit("20 per minute", methods=["POST"], error_message="Too many verification attempts. Please wait a minute.")
def verify_certificate():
    cert_data = None
    query = ""
    error = None
    if request.method == 'POST':
        query = request.form.get('cert_id', '').strip().upper()
        if query:
            cert_data = data.CERTIFICATES_DATA.get(query)
            if not cert_data:
                for key, val in data.CERTIFICATES_DATA.items():
                    if isinstance(val, dict) and val.get('roll') == query:
                        cert_data = val
                        break
            if not cert_data:
                from google_sheets import lookup_issued_certificate
                cert_data = lookup_issued_certificate(query)
            if not cert_data:
                error = f"No certificate record found for '{query}'. Please verify the ID or Roll Number."
    return render_template('verify.html', cert_data=cert_data, query=query, error=error)

@app.route('/verify/<cert_id>')
@limiter.limit("30 per minute", error_message="Too many verification attempts. Please wait a minute.")
def verify_certificate_id(cert_id):
    cert_id = cert_id.strip().upper()
    cert_data = data.CERTIFICATES_DATA.get(cert_id)
    if not cert_data:
        from google_sheets import lookup_issued_certificate
        cert_data = lookup_issued_certificate(cert_id)
    error = None
    if not cert_data:
        error = f"No certificate record found for '{cert_id}'."
    return render_template('verify.html', cert_data=cert_data, query=cert_id, error=error)

@app.route('/event/<event_slug>/calendar.ics')
def event_ics_calendar(event_slug):
    evt = next((e for e in data.EVENT_DATA if e.get('slug') == event_slug), None)
    if not evt or not evt.get('start_date'):
        return render_template('404.html'), 404

    start_dt = datetime.strptime(evt['start_date'], "%Y-%m-%d %H:%M:%S")
    end_dt = datetime.strptime(evt.get('end_date', evt['start_date']), "%Y-%m-%d %H:%M:%S")

    dtstart = start_dt.strftime("%Y%m%dT%H%M%SZ")
    dtend = end_dt.strftime("%Y%m%dT%H%M%SZ")
    dtstamp = get_ist_now().strftime("%Y%m%dT%H%M%SZ")

    summary = evt['title']
    description = evt['desc']
    location = evt.get('location', 'NIT Mizoram')

    ics_content = f"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Coding and AI Club//NIT Mizoram//EN\r\nBEGIN:VEVENT\r\nUID:{event_slug}@coding-ai-club-nitmz.ac.in\r\nDTSTAMP:{dtstamp}\r\nDTSTART:{dtstart}\r\nDTEND:{dtend}\r\nSUMMARY:{summary}\r\nDESCRIPTION:{description}\r\nLOCATION:{location}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"

    response = Response(ics_content, mimetype='text/calendar')
    response.headers['Content-Disposition'] = f'attachment; filename="{event_slug}.ics"'
    return response

@app.route('/event/<event_slug>/google-calendar')
def event_google_calendar(event_slug):
    evt = next((e for e in data.EVENT_DATA if e.get('slug') == event_slug), None)
    if not evt or not evt.get('start_date'):
        return render_template('404.html'), 404

    # Convert IST time (UTC+5:30) to UTC for Google Calendar ISO format
    start_dt = datetime.strptime(evt['start_date'], "%Y-%m-%d %H:%M:%S") - timedelta(hours=5, minutes=30)
    end_dt = datetime.strptime(evt.get('end_date', evt['start_date']), "%Y-%m-%d %H:%M:%S") - timedelta(hours=5, minutes=30)

    dtstart = start_dt.strftime("%Y%m%dT%H%M%SZ")
    dtend = end_dt.strftime("%Y%m%dT%H%M%SZ")

    title = quote(evt['title'])
    details = quote(evt['desc'])
    location = quote(evt.get('location', 'NIT Mizoram'))

    google_url = f"https://calendar.google.com/calendar/render?action=TEMPLATE&text={title}&dates={dtstart}/{dtend}&details={details}&location={location}"
    return redirect(google_url, code=302)


# ==============================================================================
# ADMIN PORTAL (HARDENED AUTH, CANVAS CONFIGURATOR & PRE-FILLED BCC MAIL)
# ==============================================================================

def _get_csrf_token():
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_urlsafe(32)
    return session['csrf_token']


def _verify_csrf_token():
    expected = session.get('csrf_token', '')
    provided = request.headers.get('X-CSRF-Token') or request.form.get('csrf_token', '')
    return bool(expected and provided and hmac.compare_digest(expected, provided))


def admin_required(view_func):
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not session.get('is_admin'):
            if request.path.startswith('/admin/api/'):
                return jsonify({"error": "Unauthorized"}), 401
            return redirect(url_for('admin_login'))
        return view_func(*args, **kwargs)
    return wrapped


@app.route('/admin/login', methods=['GET', 'POST'])
@limiter.limit("5 per minute", methods=["POST"], error_message="Too many login attempts. Please wait a minute.")
def admin_login():
    if session.get('is_admin'):
        return redirect(url_for('admin_dashboard'))

    error = None
    if request.method == 'POST':
        if not _verify_csrf_token():
            return render_template('admin_login.html', csrf_token=_get_csrf_token(), error="Invalid or expired security token. Please try again."), 403

        expected_user = os.environ.get('ADMIN_USERNAME', 'admin').strip()
        expected_hash = os.environ.get('ADMIN_PASSWORD_HASH', '').strip()
        if not expected_hash:
            app.logger.error("Admin login attempted while ADMIN_PASSWORD_HASH is not configured.")
            return render_template('admin_login.html', csrf_token=_get_csrf_token(), error="Invalid username or password."), 401

        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        user_ok = hmac.compare_digest(username.encode('utf-8'), expected_user.encode('utf-8'))
        pass_ok = check_password_hash(expected_hash, password)

        if user_ok and pass_ok:
            session.clear()
            session.permanent = True
            session['is_admin'] = True
            session['admin_user'] = expected_user
            session['csrf_token'] = secrets.token_urlsafe(32)
            return redirect(url_for('admin_dashboard'))

        error = "Invalid username or password."
        return render_template('admin_login.html', csrf_token=_get_csrf_token(), error=error), 401

    return render_template('admin_login.html', csrf_token=_get_csrf_token(), error=error)


@app.route('/admin/logout', methods=['POST'])
@admin_required
def admin_logout():
    if not _verify_csrf_token():
        return jsonify({"error": "Invalid CSRF token"}), 403
    session.clear()
    return redirect(url_for('admin_login'))


@app.route('/admin')
@admin_required
def admin_dashboard():
    from google_sheets import list_event_sheets, get_certificate_configs, list_drive_templates
    from certificates import DEFAULT_LAYOUT

    sheets = []
    configs = {}
    drive_templates = []
    local_templates = []
    load_error = None
    try:
        sheets = list_event_sheets()
        configs = get_certificate_configs()
        drive_templates = list_drive_templates()
    except Exception as e:
        app.logger.error(f"Admin dashboard Google Sheets error: {e}")
        load_error = "Unable to load Google Sheets data. Please verify Certificate_Configs and Drive permissions."

    cert_dir = os.path.join(app.root_path, 'static', 'certificates')
    if os.path.isdir(cert_dir):
        mime_map = {'.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.pdf': 'application/pdf'}
        for fn in sorted(os.listdir(cert_dir)):
            ext = os.path.splitext(fn)[1].lower()
            if ext in mime_map:
                local_templates.append({"id": f"local:{fn}", "name": fn, "mimeType": mime_map[ext]})

    return render_template(
        'admin.html',
        csrf_token=_get_csrf_token(),
        sheets=sheets,
        configs=configs,
        drive_templates=drive_templates,
        local_templates=local_templates,
        default_layout=DEFAULT_LAYOUT,
        load_error=load_error,
        admin_user=session.get('admin_user', 'admin'),
    )


@app.route('/admin/api/upload-template', methods=['POST'])
@admin_required
def admin_upload_template():
    if not _verify_csrf_token():
        return jsonify({"error": "Invalid CSRF token"}), 403

    file = request.files.get('template')
    if not file or not file.filename:
        return jsonify({"error": "No file provided."}), 400

    ext = os.path.splitext(file.filename)[1].lower()
    allowed = {'.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.pdf': 'application/pdf'}
    if ext not in allowed:
        return jsonify({"error": "Only PNG, JPEG, or PDF files are allowed."}), 400

    raw_bytes = file.read()
    if not raw_bytes or len(raw_bytes) > 7 * 1024 * 1024:
        return jsonify({"error": "File must be non-empty and under 7 MB."}), 400

    is_valid_magic = (
        (ext == '.png' and raw_bytes.startswith(b'\x89PNG\r\n\x1a\n')) or
        (ext in ('.jpg', '.jpeg') and raw_bytes.startswith(b'\xff\xd8\xff')) or
        (ext == '.pdf' and raw_bytes.startswith(b'%PDF'))
    )
    if not is_valid_magic:
        return jsonify({"error": "File content does not match its extension."}), 400

    safe_name = re.sub(r'[^A-Za-z0-9._-]', '_', os.path.basename(file.filename))
    mime_type = allowed[ext]

    # Compress oversized PNG/JPEG uploads to minimize bandwidth and storage usage
    if mime_type in ('image/png', 'image/jpeg'):
        try:
            from PIL import Image
            Image.MAX_IMAGE_PIXELS = 25_000_000
            img = Image.open(io.BytesIO(raw_bytes))
            if img.width > 2200:
                img.thumbnail((2200, 2200), Image.Resampling.LANCZOS)
            opt_buf = io.BytesIO()
            if mime_type == 'image/jpeg':
                img.convert('RGB').save(opt_buf, format='JPEG', quality=85, optimize=True)
            else:
                img.save(opt_buf, format='PNG', optimize=True)
            if len(opt_buf.getvalue()) < len(raw_bytes):
                raw_bytes = opt_buf.getvalue()
        except Exception:
            pass

    # Save locally to static/certificates/ when not on read-only Vercel filesystem
    if os.environ.get('VERCEL') != '1':
        cert_dir = os.path.join(app.root_path, 'static', 'certificates')
        os.makedirs(cert_dir, exist_ok=True)
        with open(os.path.join(cert_dir, safe_name), 'wb') as f:
            f.write(raw_bytes)
        return jsonify({"file_id": f"local:{safe_name}", "mime_type": mime_type})

    try:
        from google_sheets import upload_certificate_template
        file_id = upload_certificate_template(safe_name, raw_bytes, mime_type)
        return jsonify({"file_id": file_id, "mime_type": mime_type})
    except Exception as e:
        app.logger.error(f"Drive template upload failed: {e}")
        return jsonify({"error": "Drive upload blocked by Service Account quota. Upload the PNG/PDF to your Google Drive folder manually and select it from the dropdown."}), 400


@app.route('/admin/api/template/<path:file_id>')
@admin_required
def admin_get_template(file_id):
    if '..' in file_id or not re.match(r'^(local:)?[A-Za-z0-9._-]{3,128}$', file_id):
        return jsonify({"error": "Invalid file ID"}), 400
    from google_sheets import download_certificate_template
    data_bytes, mime_type = download_certificate_template(file_id)

    if request.args.get('preview') == '1' and mime_type in ('image/png', 'image/jpeg'):
        try:
            from PIL import Image
            img = Image.open(io.BytesIO(data_bytes)).convert('RGB')
            if img.width > 1400:
                img.thumbnail((1400, 1400), Image.Resampling.LANCZOS)
            prev_buf = io.BytesIO()
            img.save(prev_buf, format='JPEG', quality=78, optimize=True)
            data_bytes = prev_buf.getvalue()
            mime_type = 'image/jpeg'
        except Exception:
            pass

    resp = Response(data_bytes, mimetype=mime_type)
    resp.headers['Cache-Control'] = 'private, max-age=3600'
    return resp


@app.route('/admin/api/save-config', methods=['POST'])
@admin_required
def admin_save_config():
    if not _verify_csrf_token():
        return jsonify({"error": "Invalid CSRF token"}), 403

    payload = request.get_json(silent=True) or {}
    event_title = _clean_text(payload.get('event_title', ''), 120)
    sheet_id = _clean_text(payload.get('sheet_id', ''), 128)
    template_file_id = _clean_text(payload.get('template_file_id', ''), 128)
    if not event_title or not sheet_id or not template_file_id:
        return jsonify({"error": "Event title, Google Sheet, and certificate template are required."}), 400
    if not _VALID_SHEET_ID_RE.match(sheet_id):
        return jsonify({"error": "Invalid Google Sheet ID."}), 400
    if '..' in template_file_id or not _VALID_TEMPLATE_ID_RE.match(template_file_id):
        return jsonify({"error": "Invalid certificate template ID."}), 400

    event_slug = _clean_text(payload.get('event_slug', ''), 80).lower()
    if not event_slug:
        event_slug = re.sub(r'[^a-z0-9]+', '-', event_title.lower()).strip('-')[:80]
    if not _VALID_SLUG_RE.match(event_slug):
        return jsonify({"error": "Invalid event slug."}), 400

    sanitized_payload = {
        "event_slug": event_slug,
        "event_title": event_title,
        "sheet_id": sheet_id,
        "sheet_name": _clean_text(payload.get('sheet_name', ''), 120),
        "template_file_id": template_file_id,
        "template_mime": _clean_text(payload.get('template_mime', ''), 64),
        "eligibility_mode": "all_registered" if payload.get('eligibility_mode') == 'all_registered' else "participated_only",
        "enabled": "1" if str(payload.get('enabled', '1')) in ("1", "true", "True") else "0",
        "role_label": _clean_text(payload.get('role_label', 'Certificate of Participation'), 120),
        "issue_date": _clean_text(payload.get('issue_date', ''), 60),
        "layout": _sanitize_layout(payload.get('layout', {})),
    }

    from google_sheets import save_certificate_config
    slug = save_certificate_config(sanitized_payload)
    return jsonify({"status": "saved", "event_slug": slug})


@app.route('/admin/api/participants')
@admin_required
def admin_get_participants():
    sheet_id = request.args.get('sheet_id', '').strip()
    only_part = request.args.get('only_participated', '0') == '1'
    if not re.match(r'^[A-Za-z0-9_-]{10,128}$', sheet_id):
        return jsonify({"error": "Invalid sheet ID"}), 400

    from google_sheets import get_event_participants, get_google_clients
    gspread_client, _ = get_google_clients(os.environ.get('GOOGLE_SERVICE_ACCOUNT_FILE'))
    sheet_title = gspread_client.open_by_key(sheet_id).title
    participants = get_event_participants(sheet_id, only_participated=only_part)
    emails = sorted({p['email'] for p in participants if p.get('email')})
    return jsonify({
        "sheet_title": sheet_title,
        "count": len(participants),
        "email_count": len(emails),
        "emails": emails,
    })


# ==============================================================================
# STUDENT CERTIFICATE CLAIM & DOWNLOAD (/certificate)
# ==============================================================================

@app.route('/api/certificate-events')
@limiter.limit("30 per minute", error_message="Too many requests. Please wait a minute.")
def api_certificate_events():
    from google_sheets import get_certificate_configs
    try:
        all_configs = get_certificate_configs()
        items = [
            {"slug": k, "title": v.get("event_title", k)}
            for k, v in all_configs.items()
            if v.get("enabled") == "1" and v.get("template_file_id")
        ]
        return jsonify({"events": items})
    except Exception as e:
        app.logger.error(f"Certificate events API failed: {e}")
        return jsonify({"events": [], "error": "Unable to load events"}), 503


@app.route('/certificate', methods=['GET', 'POST'])
@limiter.limit("15 per minute", methods=["POST"], error_message="Too many requests. Please wait a minute.")
def claim_certificate():
    from google_sheets import get_certificate_configs, _configs_cache

    selected_slug = (request.form.get('event_slug') or request.args.get('event', '')).strip().lower()
    roll = request.form.get('roll', '').strip().upper()

    # On cold GET, render page shell immediately (~2ms) and let client fetch /api/certificate-events
    if request.method == 'GET' and _configs_cache["data"] is None:
        return render_template('certificate.html', configs={}, selected_slug=selected_slug, roll=roll, error=None, async_load=True)

    configs = {}
    error = None
    try:
        all_configs = get_certificate_configs()
        configs = {k: v for k, v in all_configs.items() if v.get('enabled') == '1' and v.get('template_file_id')}
    except Exception as e:
        app.logger.error(f"Certificate config load failed: {e}")
        error = "Certificate service is temporarily unavailable. Please try again shortly."

    if request.method == 'POST' and not error:
        from google_sheets import (
            verify_participant_eligibility,
            record_or_get_issued_certificate,
            download_certificate_template,
        )
        from certificates import render_certificate_pdf

        cfg = configs.get(selected_slug)
        if not cfg:
            error = "Selected event does not have active certificates."
        elif not roll:
            error = "Please enter your Roll Number."
        else:
            check = verify_participant_eligibility(cfg, roll)
            if not check.get('eligible'):
                error = check.get('reason', 'Not eligible for this certificate.')
            else:
                participant = check['participant']
                issue_date = cfg.get('issue_date') or get_ist_now().strftime("%B %d, %Y")
                role_label = cfg.get('role_label') or "Certificate of Participation"
                record = record_or_get_issued_certificate(
                    selected_slug,
                    cfg['event_title'],
                    participant['name'],
                    participant['roll'],
                    role_label,
                    issue_date,
                )
                tpl_bytes, tpl_mime = download_certificate_template(cfg['template_file_id'])
                public_base = os.environ.get('PUBLIC_SITE_URL', 'https://coding-ai-club-nitmizoram.vercel.app').rstrip('/')
                verify_url = f"{public_base}/verify/{quote(record['cert_id'])}"
                pdf_bytes = render_certificate_pdf(
                    tpl_bytes,
                    tpl_mime,
                    cfg.get('layout', {}),
                    {
                        "name": record['student_name'],
                        "roll": record['roll'],
                        "event_title": record['event_title'],
                        "cert_id": record['cert_id'],
                        "issue_date": record['issue_date'],
                    },
                    verify_url,
                )
                safe_roll = re.sub(r'[^A-Za-z0-9_-]', '_', record['roll'])
                safe_slug = re.sub(r'[^A-Za-z0-9_-]', '_', selected_slug)
                return send_file(
                    io.BytesIO(pdf_bytes),
                    mimetype='application/pdf',
                    as_attachment=True,
                    download_name=f"{safe_slug}_{safe_roll}_certificate.pdf",
                )

    return render_template('certificate.html', configs=configs, selected_slug=selected_slug, roll=roll, error=error)


@app.route('/robots.txt')
def robots():
    return send_from_directory(app.root_path, 'robots.txt')

@app.route('/sitemap.xml')
def sitemap():
    return send_from_directory(app.root_path, 'sitemap.xml')

# Fallback for 404 errors
@app.errorhandler(404)
def page_not_found(e):
    return render_template('404.html'), 404

if __name__ == '__main__':
    # Using 0.0.0.0 makes it reachable from Docker/Vercel environments
    app.run(host='0.0.0.0', port=8000, debug=False)
