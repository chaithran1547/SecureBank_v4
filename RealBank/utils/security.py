import hashlib, hmac, secrets, re
from datetime import datetime, timedelta

def hash_password(pw):
    salt = secrets.token_hex(32)
    key = hashlib.pbkdf2_hmac('sha256', pw.encode(), salt.encode(), 260000)
    return f"pbkdf2$sha256$260000${salt}${key.hex()}"

def verify_password(pw, stored):
    try:
        _, alg, iters, salt, expected = stored.split('$')
        key = hashlib.pbkdf2_hmac(alg, pw.encode(), salt.encode(), int(iters))
        return hmac.compare_digest(key.hex(), expected)
    except: return False

def gen_csrf(): return secrets.token_urlsafe(32)
def check_csrf(a,b): return bool(a and b and hmac.compare_digest(str(a),str(b)))

def gen_account_number():
    import random
    return "SECB" + "".join([str(random.randint(0,9)) for _ in range(12)])

def gen_txn_id():
    return "TXN" + datetime.now().strftime('%Y%m%d%H%M%S') + secrets.token_hex(3).upper()

def gen_loan_id():
    return "LN" + datetime.now().strftime('%Y%m%d') + secrets.token_hex(4).upper()

def gen_fd_id():
    return "FD" + datetime.now().strftime('%Y%m%d') + secrets.token_hex(4).upper()

def gen_ticket_id():
    return "TKT" + datetime.now().strftime('%Y%m%d%H%M') + secrets.token_hex(2).upper()

def validate_password(p):
    if len(p)<8:                         return False,"Min 8 characters required."
    if not re.search(r'[A-Z]',p):        return False,"Need at least 1 uppercase letter."
    if not re.search(r'[a-z]',p):        return False,"Need at least 1 lowercase letter."
    if not re.search(r'\d',p):           return False,"Need at least 1 digit."
    if not re.search(r'[^A-Za-z0-9]',p): return False,"Need at least 1 special character."
    return True,"Strong"

def audit_log(conn, user_id, action, details="", ip=""):
    try:
        conn.execute("INSERT INTO audit_logs (user_id,action,details,ip_address) VALUES (?,?,?,?)",
                     (user_id,action,details,ip))
        conn.commit()
    except: pass

def push_notification(conn, user_id, title, message, ntype="info"):
    try:
        conn.execute("INSERT INTO notifications (user_id,title,message,type) VALUES (?,?,?,?)",
                     (user_id,title,message,ntype))
        conn.commit()
    except: pass

def check_rate_limit(conn, ip, endpoint, limit=10, window=300):
    cutoff = (datetime.now()-timedelta(seconds=window)).strftime('%Y-%m-%d %H:%M:%S')
    count = conn.execute(
        "SELECT COUNT(*) FROM rate_limits WHERE ip_address=? AND endpoint=? AND created_at>?",
        (ip,endpoint,cutoff)).fetchone()[0]
    if count >= limit: return False
    conn.execute("INSERT INTO rate_limits (ip_address,endpoint) VALUES (?,?)",(ip,endpoint))
    conn.commit()
    return True
