from flask import Blueprint, render_template, request, session, redirect, url_for, jsonify
from models.database import get_db
from utils.security import (verify_password, hash_password, gen_csrf, check_csrf,
                             gen_account_number, validate_password, audit_log,
                             push_notification, check_rate_limit)
import re

auth_bp = Blueprint('auth', __name__)
def ip(): return request.headers.get('X-Forwarded-For', request.remote_addr)

@auth_bp.route('/login', methods=['GET','POST'])
def login():
    if 'user_id' in session:
        return redirect(url_for('index'))
    if request.method == 'GET':
        t = gen_csrf(); session['csrf_token'] = t
        return render_template('login.html', csrf_token=t)
    data = request.get_json() or {}
    aadhaar = data.get('aadhaar','').strip()
    password = data.get('password','')
    csrf = data.get('csrf_token','')
    if not check_csrf(session.get('csrf_token',''), csrf):
        return jsonify({"success":False,"error":"Invalid request. Refresh page."}), 403
    conn = get_db()
    try:
        if not check_rate_limit(conn, ip(), 'login', 10, 300):
            return jsonify({"success":False,"error":"Too many attempts. Wait 5 min."}), 429
        user = conn.execute("SELECT * FROM users WHERE aadhaar=?", (aadhaar,)).fetchone()
        if not user:
            return jsonify({"success":False,"error":"Invalid Aadhaar or password."})
        if user['is_locked']:
            return jsonify({"success":False,"error":"Account locked. Contact support."})
        if user['is_frozen']:
            return jsonify({"success":False,"error":"Account frozen. Contact branch."})
        if not verify_password(password, user['password_hash']):
            att = user['failed_attempts'] + 1
            if att >= 3:
                conn.execute("UPDATE users SET failed_attempts=?,is_locked=1 WHERE id=?",(att,user['id']))
                conn.commit()
                return jsonify({"success":False,"error":"Account locked after 3 failed attempts."})
            conn.execute("UPDATE users SET failed_attempts=? WHERE id=?",(att,user['id']))
            conn.commit()
            return jsonify({"success":False,"error":f"Wrong password. {3-att} attempt(s) left."})
        conn.execute("UPDATE users SET failed_attempts=0,last_login=datetime('now') WHERE id=?",(user['id'],))
        conn.commit()
        session.permanent = True
        session['user_id']   = user['id']
        session['role']      = user['role']
        session['full_name'] = user['full_name']
        session['aadhaar']   = user['aadhaar']
        audit_log(conn, user['id'], "LOGIN", f"Login from {ip()}", ip())
        redir = url_for('banker.dashboard') if user['role']=='banker' else url_for('customer.dashboard')
        return jsonify({"success":True,"redirect":redir})
    finally: conn.close()

@auth_bp.route('/register', methods=['GET','POST'])
def register():
    if request.method == 'GET':
        t = gen_csrf(); session['csrf_token'] = t
        return render_template('register.html', csrf_token=t)
    data = request.get_json() or {}
    csrf = data.get('csrf_token','')
    if not check_csrf(session.get('csrf_token',''), csrf):
        return jsonify({"success":False,"error":"Invalid request."}), 403
    full_name    = data.get('full_name','').strip()
    aadhaar      = data.get('aadhaar','').strip()
    pan          = data.get('pan','').strip().upper()
    mobile       = data.get('mobile','').strip()
    email        = data.get('email','').strip().lower()
    dob          = data.get('dob','').strip()
    gender       = data.get('gender','').strip()
    address      = data.get('address','').strip()
    city         = data.get('city','').strip()
    state        = data.get('state','').strip()
    pincode      = data.get('pincode','').strip()
    password     = data.get('password','')
    confirm_pw   = data.get('confirm_password','')
    account_type = data.get('account_type','Savings')
    errors = {}
    if not full_name or len(full_name)<3: errors['full_name']="Enter full name (min 3 chars)."
    if not re.match(r'^\d{12}$',aadhaar): errors['aadhaar']="Aadhaar must be exactly 12 digits."
    if aadhaar=="000000000000": errors['aadhaar']="Invalid Aadhaar."
    if not re.match(r'^[A-Z]{5}[0-9]{4}[A-Z]$',pan): errors['pan']="PAN format: ABCDE1234F"
    if not re.match(r'^[6-9]\d{9}$',mobile): errors['mobile']="Enter valid 10-digit mobile."
    if not re.match(r'^[^@]+@[^@]+\.[^@]+$',email): errors['email']="Enter valid email."
    if not dob: errors['dob']="Enter date of birth."
    if not gender: errors['gender']="Select gender."
    if not address: errors['address']="Enter address."
    if not city: errors['city']="Enter city."
    if not state: errors['state']="Select state."
    if not re.match(r'^\d{6}$',pincode): errors['pincode']="Enter valid 6-digit pincode."
    pw_ok,pw_msg = validate_password(password)
    if not pw_ok: errors['password']=pw_msg
    if password!=confirm_pw: errors['confirm_password']="Passwords do not match."
    if errors: return jsonify({"success":False,"errors":errors})
    conn = get_db()
    try:
        if conn.execute("SELECT id FROM users WHERE aadhaar=?",(aadhaar,)).fetchone():
            return jsonify({"success":False,"errors":{"aadhaar":"Aadhaar already registered."}})
        if conn.execute("SELECT id FROM users WHERE email=?",(email,)).fetchone():
            return jsonify({"success":False,"errors":{"email":"Email already registered."}})
        ph = hash_password(password)
        conn.execute("""INSERT INTO users
            (full_name,aadhaar,pan,mobile,email,password_hash,dob,gender,
             address,city,state,pincode,role,kyc_status)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,'user','Pending')""",
            (full_name,aadhaar,pan,mobile,email,ph,dob,gender,address,city,state,pincode))
        uid = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        acct_no = gen_account_number()
        while conn.execute("SELECT id FROM bank_accounts WHERE account_number=?",(acct_no,)).fetchone():
            acct_no = gen_account_number()
        min_bal = 0 if account_type=='Zero Balance' else 500
        conn.execute("""INSERT INTO bank_accounts
            (user_id,account_number,account_type,balance,min_balance)
            VALUES (?,?,?,?,?)""",(uid,acct_no,account_type,0.0,min_bal))
        push_notification(conn,uid,"Welcome to SecureBank!",
            f"Your {account_type} account {acct_no} is created. KYC verification pending.","success")
        conn.commit()
        audit_log(conn,uid,"REGISTER",f"New user: {full_name}",ip())
        return jsonify({"success":True,"account_number":acct_no,
                        "message":"Account created successfully! KYC verification pending."})
    except Exception as e:
        conn.rollback()
        return jsonify({"success":False,"error":"Registration failed. Try again."})
    finally: conn.close()

@auth_bp.route('/forgot-password', methods=['GET','POST'])
def forgot_password():
    if 'user_id' in session:
        return redirect(url_for('index'))
    if request.method == 'GET':
        t = gen_csrf(); session['csrf_token'] = t
        return render_template('forgot_password.html', csrf_token=t, step='verify')
    data = request.get_json() or {}
    csrf = data.get('csrf_token','')
    if not check_csrf(session.get('csrf_token',''), csrf):
        return jsonify({"success":False,"error":"Invalid request. Refresh page."}), 403
    conn = get_db()
    try:
        if not check_rate_limit(conn, ip(), 'forgot_password', 5, 300):
            return jsonify({"success":False,"error":"Too many attempts. Wait 5 minutes."}), 429
        aadhaar = data.get('aadhaar','').strip()
        dob     = data.get('dob','').strip()
        mobile  = data.get('mobile','').strip()
        email   = data.get('email','').strip().lower()
        if not re.match(r'^\d{12}$', aadhaar):
            return jsonify({"success":False,"error":"Enter valid 12-digit Aadhaar."})
        user = conn.execute("SELECT * FROM users WHERE aadhaar=?", (aadhaar,)).fetchone()
        if not user:
            return jsonify({"success":False,"error":"No account found with this Aadhaar."})
        if user['is_frozen']:
            return jsonify({"success":False,"error":"Account frozen. Contact branch."})
        # Verify at least 2 identity factors
        checks = 0
        if dob  and user['dob']  and dob  == user['dob']:   checks += 1
        if mobile and user['mobile'] and mobile == user['mobile']: checks += 1
        if email  and user['email']  and email  == user['email']:  checks += 1
        if checks < 2:
            return jsonify({"success":False,"error":"Identity verification failed. Provide matching Date of Birth, Mobile, and Email registered with us."})
        # Store verified user in session for reset step
        import secrets as _sec
        reset_token = _sec.token_urlsafe(32)
        session['reset_uid']   = user['id']
        session['reset_token'] = reset_token
        audit_log(conn, user['id'], "PASSWORD_RESET_VERIFY", f"Identity verified from {ip()}", ip())
        return jsonify({"success":True,"token":reset_token,"name":user['full_name']})
    finally: conn.close()

@auth_bp.route('/reset-password', methods=['POST'])
def reset_password():
    data = request.get_json() or {}
    csrf = data.get('csrf_token','')
    if not check_csrf(session.get('csrf_token',''), csrf):
        return jsonify({"success":False,"error":"Invalid request."}), 403
    reset_uid   = session.get('reset_uid')
    reset_token = session.get('reset_token')
    if not reset_uid or not reset_token:
        return jsonify({"success":False,"error":"Session expired. Start over."})
    if data.get('token','') != reset_token:
        return jsonify({"success":False,"error":"Invalid reset token."})
    new_password = data.get('new_password','')
    confirm_pw   = data.get('confirm_password','')
    pw_ok, pw_msg = validate_password(new_password)
    if not pw_ok:
        return jsonify({"success":False,"error":pw_msg})
    if new_password != confirm_pw:
        return jsonify({"success":False,"error":"Passwords do not match."})
    conn = get_db()
    try:
        user = conn.execute("SELECT * FROM users WHERE id=?", (reset_uid,)).fetchone()
        if not user:
            return jsonify({"success":False,"error":"User not found."})
        if verify_password(new_password, user['password_hash']):
            return jsonify({"success":False,"error":"New password cannot be same as current password."})
        new_hash = hash_password(new_password)
        conn.execute("""UPDATE users SET password_hash=?,failed_attempts=0,is_locked=0,
            updated_at=datetime('now') WHERE id=?""", (new_hash, reset_uid))
        push_notification(conn, reset_uid, "Password Reset Successful",
            "Your password was reset successfully. If this wasn't you, contact support immediately.", "warning")
        conn.commit()
        audit_log(conn, reset_uid, "PASSWORD_RESET", f"Reset from {ip()}", ip())
        # Clear reset session
        session.pop('reset_uid', None)
        session.pop('reset_token', None)
        return jsonify({"success":True,"message":"Password reset successfully! You can now login."})
    except Exception as e:
        conn.rollback()
        return jsonify({"success":False,"error":"Reset failed. Try again."})
    finally: conn.close()

@auth_bp.route('/logout')
def logout():
    if 'user_id' in session:
        conn = get_db()
        audit_log(conn, session['user_id'], "LOGOUT", "", ip())
        conn.close()
    session.clear()
    return redirect(url_for('auth.login'))
