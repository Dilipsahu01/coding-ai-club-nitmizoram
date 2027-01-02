# Copyright (c) 2026 Coding & AI Club, NIT Mizoram. All Rights Reserved.
import os
import re
import time
import hmac
import hashlib
import random
import threading
from datetime import datetime, timezone, timedelta
from google.oauth2 import service_account
from googleapiclient.discovery import build
import gspread

# IST Timezone for accurate Indian Standard Time in Google Sheets logs
IST = timezone(timedelta(hours=5, minutes=30))

# Global thread lock to prevent race conditions during concurrent writing within a single process
sheets_api_lock = threading.Lock()
_sheet_locks = {}
_SYSTEM_SHEETS = {"Certificate_Configs", "Issued_Certificates"}


def _get_sheet_lock(spreadsheet_id):
    """Return a per-spreadsheet threading lock for serializing duplicate checks and appends."""
    with sheets_api_lock:
        lock = _sheet_locks.get(spreadsheet_id)
        if lock is None:
            lock = threading.Lock()
            _sheet_locks[spreadsheet_id] = lock
        return lock


def _escape_drive_query_value(value):
    """Escape backslashes and single quotes for Google Drive API query string literals."""
    return str(value).replace("\\", "\\\\").replace("'", "\\'")

# --- GLOBAL CACHES (Massive Speedup for Synchronous Syncs) ---
# These stay active in memory across multiple requests on the server
_gspread_client = None
_drive_service = None
_spreadsheet_cache = {}      # Maps event_name -> spreadsheet_id
_headers_initialized = set() # Set of spreadsheet_ids that already have headers checked

def get_google_clients(creds_file):
    """Initializes Google API clients once and caches them globally to save 1-2 seconds per request."""
    global _gspread_client, _drive_service
    if _gspread_client is None or _drive_service is None:
        scopes = [
            "https://www.googleapis.com/auth/spreadsheets",
            "https://www.googleapis.com/auth/drive"
        ]
        
        # Vercel / Production Deployment Check
        client_email = os.environ.get('GOOGLE_CLIENT_EMAIL')
        private_key = os.environ.get('GOOGLE_PRIVATE_KEY')
        creds_json = os.environ.get('GOOGLE_CREDENTIALS_JSON')
        
        if client_email and private_key:
            project_id = os.environ.get('GOOGLE_PROJECT_ID')
            if not project_id and '@' in client_email:
                project_id = client_email.split('@')[1].split('.')[0]
            if not project_id:
                project_id = "website-automator"
            creds_info = {
                "type": "service_account",
                "project_id": project_id,
                "private_key": private_key.replace('\\n', '\n'),
                "client_email": client_email,
                "token_uri": "https://oauth2.googleapis.com/token"
            }
            creds = service_account.Credentials.from_service_account_info(creds_info, scopes=scopes)
        elif creds_json:
            import json
            creds_info = json.loads(creds_json)
            creds = service_account.Credentials.from_service_account_info(creds_info, scopes=scopes)
        elif creds_file and os.path.exists(creds_file):
            creds = service_account.Credentials.from_service_account_file(creds_file, scopes=scopes)
        else:
            raise FileNotFoundError("Google Credentials missing. Check GOOGLE_CLIENT_EMAIL and GOOGLE_PRIVATE_KEY in .env")
            
        _drive_service = build('drive', 'v3', credentials=creds)
        _gspread_client = gspread.authorize(creds)
    return _gspread_client, _drive_service

def sanitize_for_sheet(value):
    """
    Sanitizes values entered into the spreadsheet cells:
    1. Prevents Spreadsheet Formula Injection (CSV Injection)
    2. Prevents script/HTML injection attacks
    """
    if not value:
        return ""
    value_str = str(value).strip()
    
    # Escape leading characters to prevent Spreadsheet Formula / CSV Injection
    if value_str and value_str[0] in ('=', '+', '-', '@', '\t', '\r'):
        value_str = "'" + value_str
        
    # Strip HTML and script tags
    value_str = re.sub(r'<[^>]*>', '', value_str)
    return value_str

def sync_registration_to_folder(name, roll, email, phone, branch, degree, year, event_name, skills, ip_address=""):
    folder_id = os.environ.get('GOOGLE_DRIVE_FOLDER_ID')
    creds_file = os.environ.get('GOOGLE_SERVICE_ACCOUNT_FILE')
    client_email = os.environ.get('GOOGLE_CLIENT_EMAIL')
    private_key = os.environ.get('GOOGLE_PRIVATE_KEY')
    creds_json = os.environ.get('GOOGLE_CREDENTIALS_JSON')
    
    if not folder_id:
        return {"status": "skipped", "message": "GOOGLE_DRIVE_FOLDER_ID is not configured."}
        
    if not (client_email and private_key) and not creds_json and (not creds_file or not os.path.exists(creds_file)):
        return {"status": "skipped", "message": "Credentials not found. Please set GOOGLE_CLIENT_EMAIL and GOOGLE_PRIVATE_KEY in your .env"}

    try:
        # Sanitize all form inputs before processing
        name = sanitize_for_sheet(name)
        roll = sanitize_for_sheet(roll)
        email = sanitize_for_sheet(email)
        phone = sanitize_for_sheet(phone)
        branch = sanitize_for_sheet(branch)
        degree = sanitize_for_sheet(degree)
        year = sanitize_for_sheet(year)
        event_name = sanitize_for_sheet(event_name)
        skills = sanitize_for_sheet(skills)

        if not event_name or event_name in _SYSTEM_SHEETS:
            return {"status": "error", "message": "Invalid event target."}
        
        # Load API clients globally (instant if already loaded)
        gspread_client, drive_service = get_google_clients(creds_file)
        
        try:
            with sheets_api_lock:
                is_new = False
                spreadsheet_id = _spreadsheet_cache.get(event_name)
            
            # If not in cache, query Google Drive API (Takes ~1 second)
            if not spreadsheet_id:
                safe_name = _escape_drive_query_value(event_name)
                safe_folder = _escape_drive_query_value(folder_id)
                query = f"name = '{safe_name}' and '{safe_folder}' in parents and mimeType = 'application/vnd.google-apps.spreadsheet' and trashed = false"
                results = drive_service.files().list(q=query, spaces='drive', fields='files(id, name)').execute()
                files = results.get('files', [])
                
                if files:
                    spreadsheet_id = files[0]['id']
                else:
                    # Create new spreadsheet
                    ss = gspread_client.create(event_name)
                    spreadsheet_id = ss.id
                    is_new = True
                    
                    # Move to folder and set permissions
                    file_meta = drive_service.files().get(fileId=spreadsheet_id, fields='parents').execute()
                    previous_parents = ",".join(file_meta.get('parents', []))
                    
                    drive_service.files().update(
                        fileId=spreadsheet_id, addParents=folder_id, removeParents=previous_parents, fields='id, parents'
                    ).execute()
                    
                    try:
                        permission = {'type': 'user', 'role': 'writer', 'emailAddress': 'coding.club@nitmz.ac.in'}
                        drive_service.permissions().create(fileId=spreadsheet_id, body=permission, fields='id').execute()
                    except Exception as share_err:
                        print(f"Warning: Failed to share spreadsheet with coding.club: {share_err}")
                
                # Save to cache so next registrations are instant!
                with sheets_api_lock:
                    _spreadsheet_cache[event_name] = spreadsheet_id
                
            with _get_sheet_lock(spreadsheet_id):
                # Open spreadsheet using cached ID
                ss = gspread_client.open_by_key(spreadsheet_id)
                sheet = ss.sheet1
                
                # Prevent Duplicate Registrations (Check Roll Number in Column 4)
                try:
                    existing_rolls = sheet.col_values(4) # Column D is Roll Number
                    # Skip header, compare case-insensitive
                    if any(roll.upper() == r.upper() for r in existing_rolls[1:]):
                        return {"status": "duplicate", "message": f"Roll number {roll} is already registered."}
                except Exception:
                    pass # If sheet is empty or error fetching columns, proceed normally
                    
                # Check if we need to write headers (cached to avoid slow API read calls)
                if spreadsheet_id not in _headers_initialized:
                    try:
                        if not sheet.row_values(1):
                            sheet.append_row([
                                "Timestamp", "IP Address", "Full Name", "Roll Number", 
                                "Email Address", "Phone Number", "Branch/Department", 
                                "Degree Programme", "Academic Year", "Skills & Motivation",
                                "Participated"
                            ], value_input_option="RAW")
                    except Exception:
                        pass
                    _headers_initialized.add(spreadsheet_id)
                    
                # Append data row (Fastest operation)
                timestamp = datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S")
                sheet.append_row([
                    timestamp, sanitize_for_sheet(ip_address), name, roll, email, phone, branch, degree, year, skills, "0"
                ], value_input_option="RAW")
            
            return {"status": "success", "isNew": is_new, "spreadsheetId": spreadsheet_id}
        
        finally:
            pass
            
    except Exception as e:
        error_msg = str(e)
        if "Quota exceeded" in error_msg or "403" in error_msg:
            return {"status": "fatal_error", "message": f"CRITICAL: Spreadsheet '{event_name}' does not exist and the bot does not have storage quota to create it. Please manually create a blank spreadsheet named '{event_name}' in your Google Drive folder."}
        print(f"Error syncing registration: {e}")
        return {"status": "error", "message": "A database synchronization error occurred. Please contact coding.club@nitmz.ac.in if this persists."}

def background_sync_worker(name, roll, email, phone, branch, degree, year, event_name, skills, ip_address=""):
    max_retries = 5
    base_delay = 2.0  # seconds
    
    for attempt in range(max_retries):
        res = sync_registration_to_folder(
            name=name, roll=roll, email=email, phone=phone, branch=branch, 
            degree=degree, year=year, event_name=event_name, skills=skills, ip_address=ip_address
        )
        
        if res["status"] == "success":
            print(f"Sync success on attempt {attempt + 1}")
            return res
        elif res["status"] == "duplicate":
            print(f"Duplicate registration detected for {roll}")
            return res
        elif res["status"] == "skipped":
            print(f"Sync skipped: {res.get('message')}")
            return res
        elif res["status"] == "fatal_error":
            print(f"FATAL ERROR: {res.get('message')}")
            return res  # Stop retrying immediately for permanent errors
        else:
            error_message = res.get('message', '')
            print(f"Sync attempt {attempt + 1} failed: {error_message}")
            if attempt < max_retries - 1:
                delay = (base_delay ** attempt) + random.uniform(0.5, 1.5)
                time.sleep(delay)
            else:
                print("Max retries reached. Sync failed.")

def sync_team_registration_to_folder(ip_address, event_name, team_name, track, l_name, l_roll, l_email, l_phone, m2_name, m2_roll, m2_email, m3_name, m3_roll, m3_email, m4_name, m4_roll, m4_email):
    folder_id = os.environ.get('GOOGLE_DRIVE_FOLDER_ID')
    creds_file = os.environ.get('GOOGLE_SERVICE_ACCOUNT_FILE')
    client_email = os.environ.get('GOOGLE_CLIENT_EMAIL')
    private_key = os.environ.get('GOOGLE_PRIVATE_KEY')
    creds_json = os.environ.get('GOOGLE_CREDENTIALS_JSON')
    
    if not folder_id:
        return {"status": "skipped", "message": "GOOGLE_DRIVE_FOLDER_ID is not configured."}
        
    try:
        # Sanitize all form inputs
        s = sanitize_for_sheet
        event_name = s(event_name)
        if not event_name or event_name in _SYSTEM_SHEETS:
            return {"status": "error", "message": "Invalid event target."}
        t_name, t_track, l_n, l_r, l_e, l_p = s(team_name), s(track), s(l_name), s(l_roll), s(l_email), s(l_phone)
        m2_n, m2_r, m2_e = s(m2_name), s(m2_roll), s(m2_email)
        m3_n, m3_r, m3_e = s(m3_name), s(m3_roll), s(m3_email)
        m4_n, m4_r, m4_e = s(m4_name), s(m4_roll), s(m4_email)
        
        gspread_client, drive_service = get_google_clients(creds_file)
        
        try:
            with sheets_api_lock:
                is_new = False
                spreadsheet_id = _spreadsheet_cache.get(event_name)
            
            if not spreadsheet_id:
                safe_name = _escape_drive_query_value(event_name)
                safe_folder = _escape_drive_query_value(folder_id)
                query = f"name = '{safe_name}' and '{safe_folder}' in parents and mimeType = 'application/vnd.google-apps.spreadsheet' and trashed = false"
                results = drive_service.files().list(q=query, spaces='drive', fields='files(id, name)').execute()
                files = results.get('files', [])
                
                if files:
                    spreadsheet_id = files[0]['id']
                else:
                    ss = gspread_client.create(event_name)
                    spreadsheet_id = ss.id
                    is_new = True
                    
                    file_meta = drive_service.files().get(fileId=spreadsheet_id, fields='parents').execute()
                    previous_parents = ",".join(file_meta.get('parents', []))
                    
                    drive_service.files().update(
                        fileId=spreadsheet_id, addParents=folder_id, removeParents=previous_parents, fields='id, parents'
                    ).execute()
                    
                    try:
                        permission = {'type': 'user', 'role': 'writer', 'emailAddress': 'coding.club@nitmz.ac.in'}
                        drive_service.permissions().create(fileId=spreadsheet_id, body=permission, fields='id').execute()
                    except Exception: pass
                
                with sheets_api_lock:
                    _spreadsheet_cache[event_name] = spreadsheet_id
                
            with _get_sheet_lock(spreadsheet_id):
                ss = gspread_client.open_by_key(spreadsheet_id)
                sheet = ss.sheet1
                
                # Check Duplicates across all roll numbers
                try:
                    existing_rolls = []
                    try: existing_rolls.extend(sheet.col_values(6)[1:]) # Leader Roll
                    except Exception: pass
                    try: existing_rolls.extend(sheet.col_values(10)[1:]) # M2 Roll
                    except Exception: pass
                    try: existing_rolls.extend(sheet.col_values(13)[1:]) # M3 Roll
                    except Exception: pass
                    try: existing_rolls.extend(sheet.col_values(16)[1:]) # M4 Roll
                    except Exception: pass
                    
                    existing_rolls = [r.upper() for r in existing_rolls if r.strip()]
                    
                    submitted_rolls = [l_r, m2_r, m3_r, m4_r]
                    submitted_rolls = [r.upper() for r in submitted_rolls if r.strip()]
                    
                    for s_roll in submitted_rolls:
                        if s_roll in existing_rolls:
                            return {"status": "duplicate", "message": f"Registration Denied: A participant may only register for one team. Our records indicate that roll number {s_roll} is already associated with an existing team."}
                except Exception: pass
                    
                if spreadsheet_id not in _headers_initialized:
                    try:
                        if not sheet.row_values(1):
                            sheet.append_row([
                                "Timestamp", "IP Address", "Team Name", "Track/Domain", "Leader Name", "Leader Roll", "Leader Email", "Leader Phone", 
                                "Member 2 Name", "Member 2 Roll", "Member 2 Email", "Member 3 Name", "Member 3 Roll", "Member 3 Email", 
                                "Member 4 Name", "Member 4 Roll", "Member 4 Email", "Participated"
                            ], value_input_option="RAW")
                    except Exception: pass
                    _headers_initialized.add(spreadsheet_id)
                    
                timestamp = datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S")
                sheet.append_row([
                    timestamp, sanitize_for_sheet(ip_address), 
                    t_name, t_track,
                    l_n, l_r, l_e, l_p,
                    m2_n, m2_r, m2_e,
                    m3_n, m3_r, m3_e,
                    m4_n, m4_r, m4_e,
                    "0"
                ], value_input_option="RAW")
            
            return {"status": "success", "isNew": is_new, "spreadsheetId": spreadsheet_id}
        
        finally:
            pass
            
    except Exception as e:
        print(f"Error syncing team registration: {e}")
        return {"status": "error", "message": "A database synchronization error occurred. Please contact coding.club@nitmz.ac.in if this persists."}

def background_sync_team_worker(ip_address, event_name, team_name, track, l_name, l_roll, l_email, l_phone, m2_name, m2_roll, m2_email, m3_name, m3_roll, m3_email, m4_name, m4_roll, m4_email):
    max_retries = 5
    base_delay = 2.0
    
    for attempt in range(max_retries):
        res = sync_team_registration_to_folder(
            ip_address, event_name, team_name, track, l_name, l_roll, l_email, l_phone, m2_name, m2_roll, m2_email, m3_name, m3_roll, m3_email, m4_name, m4_roll, m4_email
        )
        if res["status"] in ["success", "duplicate", "skipped", "fatal_error"]:
            return res
        else:
            if attempt < max_retries - 1:
                time.sleep((base_delay ** attempt) + random.uniform(0.5, 1.5))
            else:
                return res

def sync_dynamic_registration_to_folder(form_id, form_data, submission, ip_address):
    folder_id = os.environ.get('GOOGLE_DRIVE_FOLDER_ID')
    creds_file = os.environ.get('GOOGLE_SERVICE_ACCOUNT_FILE')
    client_email = os.environ.get('GOOGLE_CLIENT_EMAIL')
    private_key = os.environ.get('GOOGLE_PRIVATE_KEY')
    creds_json = os.environ.get('GOOGLE_CREDENTIALS_JSON')
    
    if not folder_id:
        return {"status": "skipped", "message": "GOOGLE_DRIVE_FOLDER_ID is not configured."}
        
    try:
        gspread_client, drive_service = get_google_clients(creds_file)
        sheet_name = sanitize_for_sheet(form_data.get('sheet_name', form_data['title']))
        if not sheet_name or sheet_name in _SYSTEM_SHEETS:
            return {"status": "error", "message": "Invalid sheet target."}
        
        try:
            with sheets_api_lock:
                is_new = False
                spreadsheet_id = _spreadsheet_cache.get(sheet_name)
            
            if not spreadsheet_id:
                safe_name = _escape_drive_query_value(sheet_name)
                safe_folder = _escape_drive_query_value(folder_id)
                query = f"name = '{safe_name}' and '{safe_folder}' in parents and mimeType = 'application/vnd.google-apps.spreadsheet' and trashed = false"
                results = drive_service.files().list(q=query, spaces='drive', fields='files(id, name)').execute()
                files = results.get('files', [])
                
                if files:
                    spreadsheet_id = files[0]['id']
                else:
                    ss = gspread_client.create(sheet_name)
                    spreadsheet_id = ss.id
                    is_new = True
                    
                    file_meta = drive_service.files().get(fileId=spreadsheet_id, fields='parents').execute()
                    previous_parents = ",".join(file_meta.get('parents', []))
                    
                    drive_service.files().update(
                        fileId=spreadsheet_id, addParents=folder_id, removeParents=previous_parents, fields='id, parents'
                    ).execute()
                    
                    try:
                        permission = {'type': 'user', 'role': 'writer', 'emailAddress': 'coding.club@nitmz.ac.in'}
                        drive_service.permissions().create(fileId=spreadsheet_id, body=permission, fields='id').execute()
                    except Exception: pass
                
                with sheets_api_lock:
                    _spreadsheet_cache[sheet_name] = spreadsheet_id
                
            with _get_sheet_lock(spreadsheet_id):
                ss = gspread_client.open_by_key(spreadsheet_id)
                sheet = ss.sheet1
                
                headers = ["Timestamp", "IP Address"]
                for field in form_data['fields']:
                    headers.append(field.replace('-comp', ''))
                headers.append("Participated")
                
                # Check Duplicates
                dup_field = form_data.get('duplicate_check_field')
                if dup_field and dup_field in headers:
                    try:
                        col_index = headers.index(dup_field) + 1
                        existing_vals = sheet.col_values(col_index)
                        dup_val = sanitize_for_sheet(submission.get(dup_field, ''))
                        if dup_val and any(dup_val.strip().upper() == r.strip().upper() for r in existing_vals[1:]):
                            return {"status": "duplicate", "message": f"{dup_field} '{dup_val}' is already registered."}
                    except Exception: pass
                    
                if spreadsheet_id not in _headers_initialized:
                    try:
                        if not sheet.row_values(1):
                            sheet.append_row(headers, value_input_option="RAW")
                    except Exception: pass
                    _headers_initialized.add(spreadsheet_id)
                    
                timestamp = datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S")
                row_data = [timestamp, sanitize_for_sheet(ip_address)]
                for field in form_data['fields']:
                    base_name = field.replace('-comp', '')
                    val = submission.get(base_name, '')
                    row_data.append(sanitize_for_sheet(val))
                row_data.append("0")
                    
                sheet.append_row(row_data, value_input_option="RAW")
            
            return {"status": "success", "isNew": is_new, "spreadsheetId": spreadsheet_id}
        
        finally:
            pass
            
    except Exception as e:
        print(f"Error syncing dynamic registration: {e}")
        return {"status": "error", "message": "A database synchronization error occurred. Please contact coding.club@nitmz.ac.in if this persists."}

def background_dynamic_sync_worker(form_id, form_data, submission, ip_address):
    max_retries = 5
    base_delay = 2.0
    
    for attempt in range(max_retries):
        res = sync_dynamic_registration_to_folder(form_id, form_data, submission, ip_address)
        if res["status"] in ["success", "duplicate", "skipped", "fatal_error"]:
            return res
        else:
            if attempt < max_retries - 1:
                time.sleep((base_delay ** attempt) + random.uniform(0.5, 1.5))
            else:
                return res

def mark_attendance(roll_number, attendance_config):
    """
    Checks if a roll number exists in the registration sheet.
    If found, adds today's date as a column header (if not already present) and marks TRUE for that student.
    If not found, returns not_registered status.
    """
    folder_id = os.environ.get('GOOGLE_DRIVE_FOLDER_ID')
    creds_file = os.environ.get('GOOGLE_SERVICE_ACCOUNT_FILE')
    
    if not folder_id:
        return {"status": "error", "message": "GOOGLE_DRIVE_FOLDER_ID is not configured."}
    
    try:
        gspread_client, drive_service = get_google_clients(creds_file)
        sheet_name = attendance_config.get('sheet_name')
        if not sheet_name or sheet_name in _SYSTEM_SHEETS:
            return {"status": "error", "message": "Invalid attendance sheet."}
        
        # Find the spreadsheet
        with sheets_api_lock:
            spreadsheet_id = _spreadsheet_cache.get(sheet_name)
        
        if not spreadsheet_id:
            safe_name = _escape_drive_query_value(sheet_name)
            safe_folder = _escape_drive_query_value(folder_id)
            query = f"name = '{safe_name}' and '{safe_folder}' in parents and mimeType = 'application/vnd.google-apps.spreadsheet' and trashed = false"
            results = drive_service.files().list(q=query, spaces='drive', fields='files(id, name)').execute()
            files = results.get('files', [])
            
            if files:
                spreadsheet_id = files[0]['id']
                with sheets_api_lock:
                    _spreadsheet_cache[sheet_name] = spreadsheet_id
            else:
                return {"status": "error", "message": f"Registration sheet '{sheet_name}' not found. Please contact the admin."}
        
        with _get_sheet_lock(spreadsheet_id):
            ss = gspread_client.open_by_key(spreadsheet_id)
            sheet = ss.sheet1
            
            # Get all data to find the roll number
            all_data = sheet.get_all_values()
            if not all_data:
                return {"status": "not_registered"}
            
            headers = all_data[0]
            
            # Find Roll Number column
            roll_col_name = attendance_config.get('roll_column', 'Roll Number')
            roll_col_idx = None
            for i, h in enumerate(headers):
                if h.strip().upper() == roll_col_name.strip().upper():
                    roll_col_idx = i
                    break
            
            if roll_col_idx is None:
                return {"status": "error", "message": f"Column '{roll_col_name}' not found in the sheet."}
            
            # Find the row with matching roll number
            roll_upper = roll_number.strip().upper()
            target_row = None
            student_name = None
            for row_idx, row in enumerate(all_data[1:], start=2):  # start=2 because sheets are 1-indexed + header
                if roll_col_idx < len(row) and row[roll_col_idx].strip().upper() == roll_upper:
                    target_row = row_idx
                    # Try to get the student's name (usually the column before roll number, or first data col after Timestamp/IP)
                    name_col_idx = None
                    for ni, nh in enumerate(headers):
                        if 'name' in nh.lower() and 'team' not in nh.lower():
                            name_col_idx = ni
                            break
                    if name_col_idx is not None and name_col_idx < len(row):
                        student_name = row[name_col_idx]
                    break
            
            if target_row is None:
                return {"status": "not_registered"}
            
            # Today's date as column header in IST
            today_str = datetime.now(IST).strftime("%d-%b-%Y")
            
            # Check if today's date column already exists
            date_col_idx = None
            for i, h in enumerate(headers):
                if h.strip() == today_str:
                    date_col_idx = i + 1  # 1-indexed for gspread
                    break
            
            if date_col_idx is None:
                # Add new column header for today's date
                date_col_idx = len(headers) + 1
                sheet.update_cell(1, date_col_idx, today_str)
            
            # Check if already marked
            try:
                current_val = sheet.cell(target_row, date_col_idx).value
                if current_val and current_val.strip().upper() == "TRUE":
                    return {"status": "already_marked", "name": student_name or roll_number}
            except Exception:
                pass
            
            # Mark attendance as TRUE
            sheet.update_cell(target_row, date_col_idx, "TRUE")

            # Also mark Participated = 1 if a Participated column exists
            for i, h in enumerate(headers):
                if h.strip().lower() == "participated":
                    sheet.update_cell(target_row, i + 1, "1")
                    break
            
            return {"status": "success", "name": student_name or roll_number}
        
    except Exception as e:
        print(f"Error marking attendance: {e}")
        return {"status": "error", "message": "Unable to record attendance at this time due to a database error. Please try again shortly."}

def background_attendance_worker(roll_number, attendance_config):
    max_retries = 3
    base_delay = 2.0
    
    for attempt in range(max_retries):
        res = mark_attendance(roll_number, attendance_config)
        if res["status"] in ["success", "already_marked", "not_registered", "skipped"]:
            return res
        else:
            if attempt < max_retries - 1:
                time.sleep((base_delay ** attempt) + random.uniform(0.5, 1.5))
            else:
                return res




# ==============================================================================
# ADMIN CERTIFICATE MANAGEMENT, DRIVE TEMPLATES & LIVE VERIFICATION
# ==============================================================================

_template_cache = {}  # Maps file_id -> (bytes, mime_type)


def _get_or_create_system_sheet(sheet_name, headers):
    """Finds or creates an internal system spreadsheet in GOOGLE_DRIVE_FOLDER_ID."""
    folder_id = os.environ.get('GOOGLE_DRIVE_FOLDER_ID')
    if not folder_id:
        raise RuntimeError("GOOGLE_DRIVE_FOLDER_ID is not configured.")

    gspread_client, drive_service = get_google_clients(os.environ.get('GOOGLE_SERVICE_ACCOUNT_FILE'))

    with sheets_api_lock:
        spreadsheet_id = _spreadsheet_cache.get(sheet_name)

    if not spreadsheet_id:
        safe_name = _escape_drive_query_value(sheet_name)
        safe_folder = _escape_drive_query_value(folder_id)
        query = (
            f"name = '{safe_name}' and '{safe_folder}' in parents "
            "and mimeType = 'application/vnd.google-apps.spreadsheet' and trashed = false"
        )
        results = drive_service.files().list(q=query, spaces='drive', fields='files(id, name)').execute()
        files = results.get('files', [])
        if files:
            spreadsheet_id = files[0]['id']
        else:
            try:
                ss = gspread_client.create(sheet_name)
                spreadsheet_id = ss.id
            except Exception as create_err:
                raise RuntimeError(
                    f"Please create a blank Google Sheet named '{sheet_name}' inside your shared Google Drive folder ({create_err})."
                )
            file_meta = drive_service.files().get(fileId=spreadsheet_id, fields='parents').execute()
            prev_parents = ",".join(file_meta.get('parents', []))
            drive_service.files().update(
                fileId=spreadsheet_id, addParents=folder_id, removeParents=prev_parents, fields='id, parents'
            ).execute()
            try:
                drive_service.permissions().create(
                    fileId=spreadsheet_id,
                    body={'type': 'user', 'role': 'writer', 'emailAddress': 'coding.club@nitmz.ac.in'},
                    fields='id'
                ).execute()
            except Exception:
                pass
        _spreadsheet_cache[sheet_name] = spreadsheet_id

    ss = gspread_client.open_by_key(spreadsheet_id)
    sheet = ss.sheet1
    if headers and spreadsheet_id not in _headers_initialized:
        if not sheet.row_values(1):
            sheet.append_row(headers, value_input_option="USER_ENTERED")
        _headers_initialized.add(spreadsheet_id)
    return sheet


def list_event_sheets():
    """Lists all event registration spreadsheets in GOOGLE_DRIVE_FOLDER_ID."""
    folder_id = os.environ.get('GOOGLE_DRIVE_FOLDER_ID')
    if not folder_id:
        return []
    _, drive_service = get_google_clients(os.environ.get('GOOGLE_SERVICE_ACCOUNT_FILE'))
    safe_folder = _escape_drive_query_value(folder_id)
    query = (
        f"'{safe_folder}' in parents "
        "and mimeType = 'application/vnd.google-apps.spreadsheet' and trashed = false"
    )
    results = drive_service.files().list(
        q=query, spaces='drive', fields='files(id, name)', orderBy='name'
    ).execute()
    return [f for f in results.get('files', []) if f.get('name') not in _SYSTEM_SHEETS]


def _extract_row_participants(headers, row):
    """Extracts one or more participant dicts from a registration row (single or team)."""
    lower_headers = [h.strip().lower() for h in headers]

    participated_val = "0"
    for idx, h in enumerate(lower_headers):
        if h == "participated":
            raw = row[idx].strip() if idx < len(row) else ""
            participated_val = "1" if raw in ("1", "true", "TRUE", "yes", "YES") else "0"
            break

    # Team sheet detection (Leader + Member 2..4)
    if "leader roll" in lower_headers:
        participants = []
        prefixes = ["leader", "member 2", "member 3", "member 4"]
        for pref in prefixes:
            name_idx = next((i for i, h in enumerate(lower_headers) if h == f"{pref} name"), None)
            roll_idx = next((i for i, h in enumerate(lower_headers) if h == f"{pref} roll"), None)
            email_idx = next((i for i, h in enumerate(lower_headers) if h == f"{pref} email"), None)
            roll_val = row[roll_idx].strip().upper() if roll_idx is not None and roll_idx < len(row) else ""
            if roll_val:
                participants.append({
                    "name": row[name_idx].strip() if name_idx is not None and name_idx < len(row) else roll_val,
                    "roll": roll_val,
                    "email": row[email_idx].strip().lower() if email_idx is not None and email_idx < len(row) else "",
                    "participated": participated_val,
                })
        return participants

    # Single / dynamic form sheet detection
    name_idx = next((i for i, h in enumerate(lower_headers) if "name" in h and "team" not in h), None)
    roll_idx = next((i for i, h in enumerate(lower_headers) if "roll" in h), None)
    email_idx = next((i for i, h in enumerate(lower_headers) if "email" in h), None)

    roll_val = row[roll_idx].strip().upper() if roll_idx is not None and roll_idx < len(row) else ""
    name_val = row[name_idx].strip() if name_idx is not None and name_idx < len(row) else ""
    email_val = row[email_idx].strip().lower() if email_idx is not None and email_idx < len(row) else ""
    if not roll_val and not email_val:
        return []
    return [{
        "name": name_val or roll_val,
        "roll": roll_val,
        "email": email_val,
        "participated": participated_val,
    }]


def get_event_participants(sheet_id, only_participated=False):
    """Fetches participants from an event spreadsheet, optionally filtering Participated == 1."""
    gspread_client, _ = get_google_clients(os.environ.get('GOOGLE_SERVICE_ACCOUNT_FILE'))
    ss = gspread_client.open_by_key(sheet_id)
    all_data = ss.sheet1.get_all_values()
    if len(all_data) < 2:
        return []
    headers = all_data[0]
    participants = []
    for row in all_data[1:]:
        for p in _extract_row_participants(headers, row):
            if only_participated and p["participated"] != "1":
                continue
            participants.append(p)
    return participants


def list_drive_templates():
    """Lists PNG, JPEG, and PDF files uploaded into GOOGLE_DRIVE_FOLDER_ID."""
    folder_id = os.environ.get('GOOGLE_DRIVE_FOLDER_ID')
    if not folder_id:
        return []
    _, drive_service = get_google_clients(os.environ.get('GOOGLE_SERVICE_ACCOUNT_FILE'))
    safe_folder = _escape_drive_query_value(folder_id)
    query = (
        f"'{safe_folder}' in parents and trashed = false "
        "and (mimeType = 'image/png' or mimeType = 'image/jpeg' or mimeType = 'application/pdf')"
    )
    results = drive_service.files().list(
        q=query, spaces='drive', fields='files(id, name, mimeType)', orderBy='name'
    ).execute()
    return results.get('files', [])


def upload_certificate_template(filename, file_bytes, mime_type):
    """Uploads a PNG, JPEG, or PDF certificate template to Google Drive."""
    import io
    from googleapiclient.http import MediaIoBaseUpload

    folder_id = os.environ.get('GOOGLE_DRIVE_FOLDER_ID')
    if not folder_id:
        raise RuntimeError("GOOGLE_DRIVE_FOLDER_ID is not configured.")

    _, drive_service = get_google_clients(os.environ.get('GOOGLE_SERVICE_ACCOUNT_FILE'))
    media = MediaIoBaseUpload(io.BytesIO(file_bytes), mimetype=mime_type, resumable=False)
    metadata = {"name": f"CERT_TEMPLATE_{filename}", "parents": [folder_id]}
    created = drive_service.files().create(body=metadata, media_body=media, fields="id, mimeType").execute()
    file_id = created["id"]
    _template_cache[file_id] = (file_bytes, mime_type)
    return file_id


def download_certificate_template(file_id):
    """Loads a certificate template from static/certificates/ ('local:...') or Google Drive."""
    if file_id.startswith("local:"):
        safe_name = os.path.basename(file_id[len("local:"):])
        local_path = os.path.join(os.path.dirname(__file__), "static", "certificates", safe_name)
        if not os.path.isfile(local_path):
            raise FileNotFoundError(f"Local template '{safe_name}' not found.")
        ext = os.path.splitext(safe_name)[1].lower()
        mime_map = {'.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.pdf': 'application/pdf'}
        with open(local_path, 'rb') as f:
            return f.read(), mime_map.get(ext, 'application/octet-stream')

    if file_id in _template_cache:
        return _template_cache[file_id]

    import io
    from googleapiclient.http import MediaIoBaseDownload

    _, drive_service = get_google_clients(os.environ.get('GOOGLE_SERVICE_ACCOUNT_FILE'))
    meta = drive_service.files().get(fileId=file_id, fields="mimeType").execute()
    mime_type = meta.get("mimeType", "application/octet-stream")
    request_dl = drive_service.files().get_media(fileId=file_id)
    buf = io.BytesIO()
    downloader = MediaIoBaseDownload(buf, request_dl)
    done = False
    while not done:
        _, done = downloader.next_chunk()
    data_bytes = buf.getvalue()
    _template_cache[file_id] = (data_bytes, mime_type)
    return data_bytes, mime_type


_CONFIG_HEADERS = [
    "event_slug", "event_title", "sheet_id", "sheet_name",
    "template_file_id", "template_mime", "eligibility_mode",
    "enabled", "issue_date", "role_label", "layout_json", "updated_at"
]

_configs_cache = {"data": None, "ts": 0.0}
_CONFIGS_TTL = 120.0


def get_certificate_configs(force_refresh=False):
    """Returns all saved certificate configurations keyed by event_slug (cached for 120s)."""
    now = time.time()
    if not force_refresh and _configs_cache["data"] is not None and (now - _configs_cache["ts"]) < _CONFIGS_TTL:
        return _configs_cache["data"]

    import json
    sheet = _get_or_create_system_sheet("Certificate_Configs", None)
    rows = sheet.get_all_values()
    if not rows:
        sheet.append_row(_CONFIG_HEADERS, value_input_option="USER_ENTERED")
        rows = [_CONFIG_HEADERS]
    _headers_initialized.add(sheet.spreadsheet.id)
    configs = {}
    if len(rows) >= 2:
        headers = rows[0]
        for row in rows[1:]:
            if not row or not row[0].strip():
                continue
            item = {headers[i]: (row[i] if i < len(row) else "") for i in range(len(headers))}
            try:
                item["layout"] = json.loads(item.get("layout_json") or "{}")
            except Exception:
                item["layout"] = {}
            configs[item["event_slug"]] = item

    _configs_cache["data"] = configs
    _configs_cache["ts"] = now
    return configs


def save_certificate_config(config):
    """Creates or updates an event certificate configuration in Certificate_Configs."""
    import json
    sheet = _get_or_create_system_sheet("Certificate_Configs", _CONFIG_HEADERS)
    slug = sanitize_for_sheet(config["event_slug"]).lower().replace(" ", "-")
    now_str = datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S")
    layout_json = json.dumps(config.get("layout", {}))

    row_values = [
        slug,
        sanitize_for_sheet(config.get("event_title", "")),
        sanitize_for_sheet(config.get("sheet_id", "")),
        sanitize_for_sheet(config.get("sheet_name", "")),
        sanitize_for_sheet(config.get("template_file_id", "")),
        sanitize_for_sheet(config.get("template_mime", "")),
        "all_registered" if config.get("eligibility_mode") == "all_registered" else "participated_only",
        "1" if str(config.get("enabled", "1")) in ("1", "true", "True") else "0",
        sanitize_for_sheet(config.get("issue_date", "")),
        sanitize_for_sheet(config.get("role_label", "Certificate of Participation")),
        layout_json,
        now_str,
    ]

    all_rows = sheet.get_all_values()
    for idx, row in enumerate(all_rows[1:], start=2):
        if row and row[0].strip().lower() == slug:
            sheet.update(values=[row_values], range_name=f"A{idx}:L{idx}", value_input_option="RAW")
            _configs_cache["data"] = None
            return slug

    sheet.append_row(row_values, value_input_option="RAW")
    _configs_cache["data"] = None
    return slug


def verify_participant_eligibility(config, roll_number):
    """Verifies whether a roll number is eligible for a certificate under the event's rule."""
    roll_upper = roll_number.strip().upper()
    if not roll_upper:
        return {"eligible": False, "reason": "Please enter a valid Roll Number."}

    participants = get_event_participants(config["sheet_id"], only_participated=False)
    match = next((p for p in participants if p["roll"] == roll_upper), None)
    if not match or (config.get("eligibility_mode") != "all_registered" and match["participated"] != "1"):
        return {
            "eligible": False,
            "reason": "No eligible certificate record found for the provided details."
        }

    return {"eligible": True, "participant": match}


_ISSUED_HEADERS = [
    "cert_id", "student_name", "roll", "event_title",
    "role", "issue_date", "status", "issued_at"
]


def record_or_get_issued_certificate(event_slug, event_title, student_name, roll, role, issue_date):
    """Returns existing certificate record for (roll, event_title) or creates and logs a new one."""
    sheet = _get_or_create_system_sheet("Issued_Certificates", _ISSUED_HEADERS)
    rows = sheet.get_all_values()
    roll_upper = roll.strip().upper()

    for row in rows[1:]:
        if len(row) >= 4 and row[2].strip().upper() == roll_upper and row[3].strip().lower() == event_title.strip().lower():
            return {
                "cert_id": row[0],
                "student_name": row[1],
                "roll": row[2],
                "event_title": row[3],
                "role": row[4] if len(row) > 4 else role,
                "issue_date": row[5] if len(row) > 5 else issue_date,
                "status": row[6] if len(row) > 6 else "Official & Verified",
            }

    cert_secret = (os.environ.get('CERT_ID_SECRET') or os.environ.get('FLASK_SECRET_KEY') or 'club-cert-fallback-key').encode('utf-8')
    digest = hmac.new(cert_secret, f"{event_slug}:{roll_upper}".encode('utf-8'), hashlib.sha256).hexdigest()[:8].upper()
    year_str = datetime.now(IST).strftime("%Y")
    slug_code = re.sub(r'[^A-Z0-9]', '', event_slug.upper())[:6] or "EVT"
    cert_id = f"CERT-{year_str}-{slug_code}-{digest}"
    now_str = datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S")

    record = {
        "cert_id": cert_id,
        "student_name": sanitize_for_sheet(student_name),
        "roll": sanitize_for_sheet(roll_upper),
        "event_title": sanitize_for_sheet(event_title),
        "role": sanitize_for_sheet(role),
        "issue_date": sanitize_for_sheet(issue_date),
        "status": "Official & Verified",
    }
    sheet.append_row([
        record["cert_id"], record["student_name"], record["roll"],
        record["event_title"], record["role"], record["issue_date"],
        record["status"], now_str
    ], value_input_option="RAW")
    return record


def lookup_issued_certificate(query):
    """Looks up an issued certificate by Cert ID or Roll Number in Issued_Certificates."""
    q_upper = query.strip().upper()
    if not q_upper:
        return None
    try:
        sheet = _get_or_create_system_sheet("Issued_Certificates", _ISSUED_HEADERS)
        rows = sheet.get_all_values()
        for row in reversed(rows[1:]):
            if len(row) >= 4 and (row[0].strip().upper() == q_upper or row[2].strip().upper() == q_upper):
                return {
                    "cert_id": row[0],
                    "student_name": row[1],
                    "roll": row[2],
                    "event_title": row[3],
                    "role": row[4] if len(row) > 4 else "Participant",
                    "issue_date": row[5] if len(row) > 5 else "",
                    "status": row[6] if len(row) > 6 else "Official & Verified",
                }
    except Exception as e:
        print(f"Issued_Certificates lookup skipped/failed: {e}")
    return None
