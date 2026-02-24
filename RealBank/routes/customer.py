from flask import Blueprint, render_template, request, session, redirect, url_for, jsonify, Response, make_response
from functools import wraps
from models.database import get_db
from utils.security import gen_csrf, check_csrf, gen_txn_id, audit_log, push_notification, gen_fd_id, gen_ticket_id
from ml_model.fraud_detection import fraud_detector
import csv, io, re
from datetime import datetime, timedelta

customer_bp = Blueprint('customer', __name__)
WITHDRAW_LIMIT = 50000
TRANSFER_LIMIT = 50000

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session: return redirect(url_for('auth.login'))
        if session.get('role') == 'banker': return redirect(url_for('banker.dashboard'))
        return f(*args, **kwargs)
    return decorated

def ip(): return request.headers.get('X-Forwarded-For', request.remote_addr)

def get_user(conn, uid):
    return conn.execute("""SELECT u.*,ba.account_number,ba.balance,ba.account_type,
               ba.ifsc_code,ba.micr_code,ba.branch,ba.min_balance,ba.interest_rate,ba.is_active
        FROM users u JOIN bank_accounts ba ON ba.user_id=u.id WHERE u.id=?""",(uid,)).fetchone()

# ── Dashboard ─────────────────────────────────────────────────────────────────
@customer_bp.route('/dashboard')
@login_required
def dashboard():
    conn = get_db()
    try:
        user = get_user(conn, session['user_id'])
        recent_txns = conn.execute("""SELECT * FROM transactions WHERE from_account=? OR to_account=?
            ORDER BY created_at DESC LIMIT 10""",
            (user['account_number'],user['account_number'])).fetchall()
        notifs = conn.execute("""SELECT * FROM notifications WHERE user_id=? AND is_read=0
            ORDER BY created_at DESC LIMIT 5""",(session['user_id'],)).fetchall()
        active_loan = conn.execute("""SELECT * FROM loan_applications
            WHERE user_id=? AND status='Disbursed' ORDER BY disbursed_at DESC LIMIT 1""",
            (session['user_id'],)).fetchone()
        fds = conn.execute("SELECT COUNT(*) FROM fixed_deposits WHERE user_id=? AND status='Active'",
            (session['user_id'],)).fetchone()[0]
        this_month_spend = conn.execute("""SELECT COALESCE(SUM(amount),0) FROM transactions
            WHERE from_account=? AND txn_type IN ('Withdraw','Transfer')
            AND strftime('%Y-%m',created_at)=strftime('%Y-%m','now') AND status='Success'""",
            (user['account_number'],)).fetchone()[0]
        t = gen_csrf(); session['csrf_token'] = t
        return render_template('customer/dashboard.html', user=user,
            recent_txns=recent_txns, notifs=notifs, active_loan=active_loan,
            fd_count=fds, this_month_spend=this_month_spend,
            csrf_token=t, withdraw_limit=WITHDRAW_LIMIT, transfer_limit=TRANSFER_LIMIT)
    finally: conn.close()

# ── Deposit ───────────────────────────────────────────────────────────────────
@customer_bp.route('/deposit', methods=['POST'])
@login_required
def deposit():
    data = request.get_json() or {}
    amount = float(data.get('amount',0))
    csrf = data.get('csrf_token','')
    if not check_csrf(session.get('csrf_token',''),csrf):
        return jsonify({"success":False,"error":"Invalid CSRF."}),403
    if amount<=0 or amount>1000000: return jsonify({"success":False,"error":"Invalid amount."})
    conn = get_db()
    try:
        user = get_user(conn, session['user_id'])
        if user['kyc_status']!='Approved': return jsonify({"success":False,"error":"KYC not approved yet."})
        if user['is_frozen']: return jsonify({"success":False,"error":"Account frozen."})
        new_bal = user['balance'] + amount
        txn_id = gen_txn_id()
        conn.execute("UPDATE bank_accounts SET balance=? WHERE user_id=?",(new_bal,session['user_id']))
        conn.execute("""INSERT INTO transactions
            (txn_id,to_account,txn_type,amount,balance_after,description,category,status,ip_address)
            VALUES (?,?,'Deposit',?,?,?,?,?,?)""",
            (txn_id,user['account_number'],amount,new_bal,
             data.get('description','Cash Deposit'),data.get('category','General'),'Success',ip()))
        push_notification(conn,session['user_id'],"Deposit Successful",
            f"Rs.{amount:,.2f} deposited. Balance: Rs.{new_bal:,.2f}","success")
        conn.commit()
        audit_log(conn,session['user_id'],"DEPOSIT",f"Rs.{amount:.2f}",ip())
        return jsonify({"success":True,"new_balance":new_bal,"txn_id":txn_id,
                        "message":f"Rs.{amount:,.2f} deposited successfully!"})
    except Exception as e: conn.rollback(); return jsonify({"success":False,"error":str(e)})
    finally: conn.close()

# ── Withdraw ──────────────────────────────────────────────────────────────────
@customer_bp.route('/withdraw', methods=['POST'])
@login_required
def withdraw():
    data = request.get_json() or {}
    amount = float(data.get('amount',0))
    csrf = data.get('csrf_token','')
    if not check_csrf(session.get('csrf_token',''),csrf): return jsonify({"success":False,"error":"Invalid CSRF."}),403
    if amount<=0: return jsonify({"success":False,"error":"Enter valid amount."})
    if amount>WITHDRAW_LIMIT: return jsonify({"success":False,"error":f"Max withdrawal: Rs.{WITHDRAW_LIMIT:,}"})
    conn = get_db()
    try:
        user = get_user(conn,session['user_id'])
        if user['kyc_status']!='Approved': return jsonify({"success":False,"error":"KYC not approved yet."})
        if user['is_frozen']: return jsonify({"success":False,"error":"Account frozen."})
        if amount > user['balance']: return jsonify({"success":False,"error":"Insufficient balance."})
        if (user['balance']-amount) < user['min_balance']:
            return jsonify({"success":False,"error":f"Maintain min balance: Rs.{user['min_balance']:,.0f}"})
        analysis = fraud_detector.analyze(conn,user['account_number'],amount,'Withdraw',ip())
        new_bal = user['balance'] - amount
        txn_id = gen_txn_id()
        fraud_flag = 1 if analysis['is_fraud'] else 0
        fraud_reason = "; ".join(analysis['reasons']) if analysis['reasons'] else None
        conn.execute("UPDATE bank_accounts SET balance=? WHERE user_id=?",(new_bal,session['user_id']))
        conn.execute("""INSERT INTO transactions
            (txn_id,from_account,txn_type,amount,balance_after,description,category,status,fraud_flag,fraud_reason,ip_address)
            VALUES (?,?,'Withdraw',?,?,?,?,?,?,?,?)""",
            (txn_id,user['account_number'],amount,new_bal,
             data.get('description','Cash Withdrawal'),data.get('category','General'),
             'Success',fraud_flag,fraud_reason,ip()))
        txn_db_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        if analysis['is_fraud']:
            conn.execute("INSERT INTO fraud_logs (transaction_id,account_number,reason,severity,risk_score) VALUES (?,?,?,?,?)",
                (txn_db_id,user['account_number'],fraud_reason,analysis['severity'],analysis['score']))
        push_notification(conn,session['user_id'],"Withdrawal Alert",
            f"Rs.{amount:,.2f} withdrawn. Balance: Rs.{new_bal:,.2f}","warning")
        conn.commit()
        audit_log(conn,session['user_id'],"WITHDRAW",f"Rs.{amount:.2f}",ip())
        return jsonify({"success":True,"new_balance":new_bal,"txn_id":txn_id,
                        "message":f"Rs.{amount:,.2f} withdrawn!",
                        "warning":f"⚠ Flagged: {fraud_reason}" if analysis['is_fraud'] else None})
    except Exception as e: conn.rollback(); return jsonify({"success":False,"error":str(e)})
    finally: conn.close()

# ── Transfer ──────────────────────────────────────────────────────────────────
@customer_bp.route('/transfer', methods=['POST'])
@login_required
def transfer():
    data = request.get_json() or {}
    amount = float(data.get('amount',0))
    to_account = data.get('to_account','').strip()
    csrf = data.get('csrf_token','')
    if not check_csrf(session.get('csrf_token',''),csrf): return jsonify({"success":False,"error":"Invalid CSRF."}),403
    if amount<=0: return jsonify({"success":False,"error":"Enter valid amount."})
    if amount>TRANSFER_LIMIT: return jsonify({"success":False,"error":f"Max transfer: Rs.{TRANSFER_LIMIT:,}"})
    if not to_account: return jsonify({"success":False,"error":"Enter recipient account."})
    conn = get_db()
    try:
        user = get_user(conn,session['user_id'])
        if user['kyc_status']!='Approved': return jsonify({"success":False,"error":"KYC not approved yet."})
        if user['is_frozen']: return jsonify({"success":False,"error":"Account frozen."})
        if to_account==user['account_number']: return jsonify({"success":False,"error":"Cannot transfer to own account."})
        if amount>user['balance']: return jsonify({"success":False,"error":"Insufficient balance."})
        if (user['balance']-amount)<user['min_balance']:
            return jsonify({"success":False,"error":f"Maintain min balance: Rs.{user['min_balance']:,.0f}"})
        recip_acc = conn.execute("SELECT * FROM bank_accounts WHERE account_number=?",(to_account,)).fetchone()
        if not recip_acc: return jsonify({"success":False,"error":"Recipient account not found."})
        recip_user = conn.execute("SELECT * FROM users WHERE id=?",(recip_acc['user_id'],)).fetchone()
        if recip_user['is_frozen']: return jsonify({"success":False,"error":"Recipient account is frozen."})
        analysis = fraud_detector.analyze(conn,user['account_number'],amount,'Transfer',ip())
        new_bal_s = user['balance']-amount
        new_bal_r = recip_acc['balance']+amount
        txn_id = gen_txn_id()
        fraud_flag = 1 if analysis['is_fraud'] else 0
        fraud_reason = "; ".join(analysis['reasons']) if analysis['reasons'] else None
        conn.execute("UPDATE bank_accounts SET balance=? WHERE account_number=?",(new_bal_s,user['account_number']))
        conn.execute("UPDATE bank_accounts SET balance=? WHERE account_number=?",(new_bal_r,to_account))
        conn.execute("""INSERT INTO transactions
            (txn_id,from_account,to_account,txn_type,amount,balance_after,description,category,status,fraud_flag,fraud_reason,ip_address)
            VALUES (?,?,?,'Transfer',?,?,?,?,?,?,?,?)""",
            (txn_id,user['account_number'],to_account,amount,new_bal_s,
             data.get('description','Fund Transfer'),data.get('category','Transfer'),
             'Success',fraud_flag,fraud_reason,ip()))
        txn_db_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        if analysis['is_fraud']:
            conn.execute("INSERT INTO fraud_logs (transaction_id,account_number,reason,severity,risk_score) VALUES (?,?,?,?,?)",
                (txn_db_id,user['account_number'],fraud_reason,analysis['severity'],analysis['score']))
        push_notification(conn,session['user_id'],"Transfer Sent",
            f"Rs.{amount:,.2f} sent to {recip_user['full_name']}","warning")
        push_notification(conn,recip_acc['user_id'],"Money Received",
            f"Rs.{amount:,.2f} received from {user['full_name']}","success")
        conn.commit()
        audit_log(conn,session['user_id'],"TRANSFER",f"Rs.{amount:.2f} to {to_account}",ip())
        return jsonify({"success":True,"new_balance":new_bal_s,"txn_id":txn_id,
                        "recipient_name":recip_user['full_name'],
                        "message":f"Rs.{amount:,.2f} transferred to {recip_user['full_name']}!"})
    except Exception as e: conn.rollback(); return jsonify({"success":False,"error":str(e)})
    finally: conn.close()

# ── Transactions ──────────────────────────────────────────────────────────────
@customer_bp.route('/transactions')
@login_required
def transactions():
    conn = get_db()
    try:
        user = get_user(conn,session['user_id'])
        txn_type = request.args.get('type','')
        category = request.args.get('category','')
        from_date = request.args.get('from','')
        to_date = request.args.get('to','')
        q = "SELECT * FROM transactions WHERE (from_account=? OR to_account=?)"
        params = [user['account_number'],user['account_number']]
        if txn_type: q+=" AND txn_type=?"; params.append(txn_type)
        if category: q+=" AND category=?"; params.append(category)
        if from_date: q+=" AND date(created_at)>=?"; params.append(from_date)
        if to_date: q+=" AND date(created_at)<=?"; params.append(to_date)
        q+=" ORDER BY created_at DESC LIMIT 200"
        txns = conn.execute(q,params).fetchall()
        return render_template('customer/transactions.html',user=user,transactions=txns,
            txn_type=txn_type,category=category,from_date=from_date,to_date=to_date)
    finally: conn.close()

# ── Download Statement ────────────────────────────────────────────────────────
@customer_bp.route('/statement/csv')
@login_required
def statement_csv():
    conn = get_db()
    try:
        user = get_user(conn,session['user_id'])
        months = request.args.get('months','3')
        txns = conn.execute("""SELECT * FROM transactions
            WHERE (from_account=? OR to_account=?) AND created_at>=datetime('now',?)
            ORDER BY created_at DESC""",(user['account_number'],user['account_number'],f'-{months} months')).fetchall()
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(['Date','TXN ID','Type','Debit(Rs.)','Credit(Rs.)','Balance','Description','Status'])
        for t in txns:
            dr = t['amount'] if t['from_account']==user['account_number'] else ''
            cr = t['amount'] if t['to_account']==user['account_number'] else ''
            writer.writerow([t['created_at'][:16],t['txn_id'],t['txn_type'],
                             dr,cr,t['balance_after'],t['description'] or '',t['status']])
        resp = make_response(out.getvalue())
        resp.headers['Content-Type'] = 'text/csv'
        resp.headers['Content-Disposition'] = f'attachment; filename=statement_{user["account_number"]}_{months}M.csv'
        return resp
    finally: conn.close()

# ── Profile ────────────────────────────────────────────────────────────────────
@customer_bp.route('/profile')
@login_required
def profile():
    conn = get_db()
    try:
        user = get_user(conn,session['user_id'])
        fds = conn.execute("SELECT * FROM fixed_deposits WHERE user_id=? ORDER BY created_at DESC",
            (session['user_id'],)).fetchall()
        tickets = conn.execute("SELECT * FROM support_tickets WHERE user_id=? ORDER BY created_at DESC LIMIT 5",
            (session['user_id'],)).fetchall()
        return render_template('customer/profile.html',user=user,fds=fds,tickets=tickets)
    finally: conn.close()

# ── Beneficiaries ─────────────────────────────────────────────────────────────
@customer_bp.route('/beneficiaries')
@login_required
def beneficiaries():
    conn = get_db()
    try:
        user = get_user(conn,session['user_id'])
        bens = conn.execute("""SELECT * FROM beneficiaries WHERE user_id=? AND is_active=1
            ORDER BY created_at DESC""",(session['user_id'],)).fetchall()
        t = gen_csrf(); session['csrf_token'] = t
        return render_template('customer/beneficiaries.html',user=user,beneficiaries=bens,csrf_token=t)
    finally: conn.close()

@customer_bp.route('/beneficiaries/add', methods=['POST'])
@login_required
def add_beneficiary():
    data = request.get_json() or {}
    if not check_csrf(session.get('csrf_token',''),data.get('csrf_token','')):
        return jsonify({"success":False,"error":"Invalid CSRF."}),403
    name = data.get('name','').strip()
    acct = data.get('account_number','').strip()
    bank = data.get('bank_name','SecureBank').strip()
    ifsc = data.get('ifsc_code','SECB0001234').strip()
    nick = data.get('nickname','').strip()
    if not name or not acct: return jsonify({"success":False,"error":"Name and account required."})
    conn = get_db()
    try:
        exists = conn.execute("SELECT id FROM beneficiaries WHERE user_id=? AND account_number=? AND is_active=1",
            (session['user_id'],acct)).fetchone()
        if exists: return jsonify({"success":False,"error":"Beneficiary already added."})
        conn.execute("INSERT INTO beneficiaries (user_id,name,account_number,bank_name,ifsc_code,nickname) VALUES (?,?,?,?,?,?)",
            (session['user_id'],name,acct,bank,ifsc,nick or None))
        conn.commit()
        return jsonify({"success":True,"message":"Beneficiary added successfully!"})
    except Exception as e: conn.rollback(); return jsonify({"success":False,"error":str(e)})
    finally: conn.close()

@customer_bp.route('/beneficiaries/delete/<int:bid>', methods=['POST'])
@login_required
def delete_beneficiary(bid):
    data = request.get_json() or {}
    if not check_csrf(session.get('csrf_token',''),data.get('csrf_token','')):
        return jsonify({"success":False,"error":"Invalid CSRF."}),403
    conn = get_db()
    try:
        conn.execute("UPDATE beneficiaries SET is_active=0 WHERE id=? AND user_id=?",(bid,session['user_id']))
        conn.commit()
        return jsonify({"success":True,"message":"Beneficiary removed."})
    finally: conn.close()

# ── Fixed Deposits ─────────────────────────────────────────────────────────────
@customer_bp.route('/fd')
@login_required
def fd_list():
    conn = get_db()
    try:
        user = get_user(conn,session['user_id'])
        fds = conn.execute("SELECT * FROM fixed_deposits WHERE user_id=? ORDER BY created_at DESC",
            (session['user_id'],)).fetchall()
        t = gen_csrf(); session['csrf_token'] = t
        return render_template('customer/fd.html',user=user,fds=fds,csrf_token=t)
    finally: conn.close()

@customer_bp.route('/fd/create', methods=['POST'])
@login_required
def fd_create():
    data = request.get_json() or {}
    if not check_csrf(session.get('csrf_token',''),data.get('csrf_token','')):
        return jsonify({"success":False,"error":"Invalid CSRF."}),403
    principal = float(data.get('principal',0))
    tenure = int(data.get('tenure',12))
    if principal < 1000: return jsonify({"success":False,"error":"Min FD amount: Rs.1,000"})
    if tenure < 1 or tenure > 120: return jsonify({"success":False,"error":"Tenure: 1-120 months."})
    rates = {range(1,4):5.5,range(4,7):6.0,range(7,13):6.5,range(13,25):7.0,
             range(25,37):7.25,range(37,61):7.5,range(61,121):7.75}
    rate = 5.5
    for r,v in rates.items():
        if tenure in r: rate=v; break
    maturity = round(principal * (1 + rate/100*tenure/12), 2)
    from datetime import date
    mat_date = (datetime.now() + timedelta(days=30*tenure)).strftime('%Y-%m-%d')
    conn = get_db()
    try:
        user = get_user(conn,session['user_id'])
        if user['kyc_status']!='Approved': return jsonify({"success":False,"error":"KYC required."})
        if principal > user['balance']: return jsonify({"success":False,"error":"Insufficient balance."})
        new_bal = user['balance'] - principal
        fd_id = gen_fd_id()
        txn_id = gen_txn_id()
        conn.execute("UPDATE bank_accounts SET balance=? WHERE user_id=?",(new_bal,session['user_id']))
        conn.execute("""INSERT INTO transactions (txn_id,from_account,txn_type,amount,balance_after,description,status,ip_address)
            VALUES (?,?,'FD Booking',?,?,?,?,?)""",
            (txn_id,user['account_number'],principal,new_bal,f"Fixed Deposit {fd_id}","Success",ip()))
        conn.execute("""INSERT INTO fixed_deposits (fd_id,user_id,account_number,principal,interest_rate,tenure_months,maturity_amount,maturity_date)
            VALUES (?,?,?,?,?,?,?,?)""",
            (fd_id,session['user_id'],user['account_number'],principal,rate,tenure,maturity,mat_date))
        push_notification(conn,session['user_id'],"FD Created",
            f"FD {fd_id} of Rs.{principal:,.2f} @ {rate}% created. Matures: {mat_date}","success")
        conn.commit()
        return jsonify({"success":True,"fd_id":fd_id,"rate":rate,"maturity":maturity,
                        "maturity_date":mat_date,"new_balance":new_bal,
                        "message":f"FD of Rs.{principal:,.2f} created @ {rate}% p.a.!"})
    except Exception as e: conn.rollback(); return jsonify({"success":False,"error":str(e)})
    finally: conn.close()

@customer_bp.route('/fd/break/<int:fd_id>', methods=['POST'])
@login_required
def fd_break(fd_id):
    data = request.get_json() or {}
    if not check_csrf(session.get('csrf_token',''),data.get('csrf_token','')):
        return jsonify({"success":False,"error":"Invalid CSRF."}),403
    conn = get_db()
    try:
        fd = conn.execute("SELECT * FROM fixed_deposits WHERE id=? AND user_id=?",(fd_id,session['user_id'])).fetchone()
        if not fd or fd['status']!='Active': return jsonify({"success":False,"error":"FD not found."})
        # 1% penalty on principal for premature withdrawal
        penalty = round(fd['principal']*0.01,2)
        payout = round(fd['principal']-penalty,2)
        user = get_user(conn,session['user_id'])
        new_bal = user['balance']+payout
        txn_id = gen_txn_id()
        conn.execute("UPDATE bank_accounts SET balance=? WHERE user_id=?",(new_bal,session['user_id']))
        conn.execute("""INSERT INTO transactions (txn_id,to_account,txn_type,amount,balance_after,description,status,ip_address)
            VALUES (?,?,'FD Break',?,?,?,?,?)""",
            (txn_id,user['account_number'],payout,new_bal,f"Premature FD Break {fd['fd_id']} (Penalty: Rs.{penalty})","Success",ip()))
        conn.execute("UPDATE fixed_deposits SET status='Broken' WHERE id=?",(fd_id,))
        push_notification(conn,session['user_id'],"FD Broken",
            f"FD {fd['fd_id']} broken. Rs.{payout:,.2f} credited (Penalty: Rs.{penalty})","warning")
        conn.commit()
        return jsonify({"success":True,"payout":payout,"penalty":penalty,"new_balance":new_bal,
                        "message":f"FD broken. Rs.{payout:,.2f} credited (1% penalty applied)."})
    except Exception as e: conn.rollback(); return jsonify({"success":False,"error":str(e)})
    finally: conn.close()

# ── Support Tickets ────────────────────────────────────────────────────────────
@customer_bp.route('/support', methods=['GET','POST'])
@login_required
def support():
    conn = get_db()
    try:
        user = get_user(conn,session['user_id'])
        if request.method=='GET':
            tickets = conn.execute("SELECT * FROM support_tickets WHERE user_id=? ORDER BY created_at DESC",
                (session['user_id'],)).fetchall()
            t = gen_csrf(); session['csrf_token'] = t
            return render_template('customer/support.html',user=user,tickets=tickets,csrf_token=t)
        data = request.get_json() or {}
        if not check_csrf(session.get('csrf_token',''),data.get('csrf_token','')):
            return jsonify({"success":False,"error":"Invalid CSRF."}),403
        subject = data.get('subject','').strip()
        description = data.get('description','').strip()
        category = data.get('category','General')
        priority = data.get('priority','Medium')
        if not subject or not description:
            return jsonify({"success":False,"error":"Subject and description required."})
        ticket_id = gen_ticket_id()
        conn.execute("""INSERT INTO support_tickets (ticket_id,user_id,subject,description,category,priority)
            VALUES (?,?,?,?,?,?)""",(ticket_id,session['user_id'],subject,description,category,priority))
        conn.commit()
        return jsonify({"success":True,"ticket_id":ticket_id,
                        "message":f"Ticket {ticket_id} raised. We'll respond within 24 hours."})
    except Exception as e: conn.rollback(); return jsonify({"success":False,"error":str(e)})
    finally: conn.close()

# ── Notifications ─────────────────────────────────────────────────────────────
@customer_bp.route('/notifications/read', methods=['POST'])
@login_required
def read_notifications():
    conn = get_db()
    try:
        conn.execute("UPDATE notifications SET is_read=1 WHERE user_id=?",(session['user_id'],))
        conn.commit()
        return jsonify({"success":True})
    finally: conn.close()

@customer_bp.route('/api/balance')
@login_required
def api_balance():
    conn = get_db()
    try:
        bal = conn.execute("SELECT balance FROM bank_accounts WHERE user_id=?",(session['user_id'],)).fetchone()
        return jsonify({"balance": bal['balance'] if bal else 0})
    finally: conn.close()

@customer_bp.route('/api/lookup-account')
@login_required
def lookup_account():
    acct = request.args.get('account','').strip()
    if not acct: return jsonify({"found":False})
    conn = get_db()
    try:
        rec = conn.execute("""SELECT u.full_name,ba.account_type FROM bank_accounts ba
            JOIN users u ON u.id=ba.user_id WHERE ba.account_number=?""",(acct,)).fetchone()
        if rec: return jsonify({"found":True,"name":rec['full_name'],"type":rec['account_type']})
        return jsonify({"found":False})
    finally: conn.close()
