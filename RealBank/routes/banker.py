from flask import Blueprint, render_template, request, session, redirect, url_for, jsonify, make_response, Response
from functools import wraps
from models.database import get_db
from utils.security import gen_csrf, check_csrf, audit_log, push_notification, gen_txn_id
import io, csv

banker_bp = Blueprint('banker', __name__)
def ip(): return request.headers.get('X-Forwarded-For', request.remote_addr)

def banker_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session or session.get('role')!='banker':
            return redirect(url_for('auth.login'))
        return f(*args, **kwargs)
    return decorated

# ── Dashboard ─────────────────────────────────────────────────────────────────
@banker_bp.route('/banker/dashboard')
@banker_required
def dashboard():
    conn = get_db()
    try:
        total_users   = conn.execute("SELECT COUNT(*) FROM users WHERE role='user'").fetchone()[0]
        pending_kyc   = conn.execute("SELECT COUNT(*) FROM users WHERE kyc_status='Pending' AND role='user'").fetchone()[0]
        frozen_accts  = conn.execute("SELECT COUNT(*) FROM users WHERE is_frozen=1").fetchone()[0]
        total_balance = conn.execute("SELECT COALESCE(SUM(balance),0) FROM bank_accounts WHERE account_type!='Admin'").fetchone()[0]
        total_txns    = conn.execute("SELECT COUNT(*) FROM transactions").fetchone()[0]
        fraud_alerts  = conn.execute("SELECT COUNT(*) FROM fraud_logs WHERE is_resolved=0").fetchone()[0]
        today_txns    = conn.execute("SELECT COUNT(*) FROM transactions WHERE date(created_at)=date('now')").fetchone()[0]
        today_amount  = conn.execute("SELECT COALESCE(SUM(amount),0) FROM transactions WHERE date(created_at)=date('now')").fetchone()[0]
        active_loans  = conn.execute("SELECT COUNT(*) FROM loan_applications WHERE status='Disbursed'").fetchone()[0]
        total_loan_portfolio = conn.execute("SELECT COALESCE(SUM(amount_remaining),0) FROM loan_applications WHERE status='Disbursed'").fetchone()[0]
        open_tickets  = conn.execute("SELECT COUNT(*) FROM support_tickets WHERE status='Open'").fetchone()[0]
        recent_fraud  = conn.execute("""SELECT fl.*,COALESCE(t.txn_id,'N/A') as txn_id,
                COALESCE(t.amount,0) as amount,COALESCE(t.txn_type,'N/A') as txn_type
            FROM fraud_logs fl LEFT JOIN transactions t ON t.id=fl.transaction_id
            WHERE fl.is_resolved=0 ORDER BY fl.created_at DESC LIMIT 8""").fetchall()
        recent_users  = conn.execute("""SELECT u.id,u.full_name,u.kyc_status,u.created_at,
                ba.account_number,ba.balance FROM users u JOIN bank_accounts ba ON ba.user_id=u.id
            WHERE u.role='user' ORDER BY u.created_at DESC LIMIT 6""").fetchall()
        recent_txns   = conn.execute("SELECT * FROM transactions ORDER BY created_at DESC LIMIT 10").fetchall()
        daily_chart   = conn.execute("""SELECT date(created_at) as day,COUNT(*) as cnt,COALESCE(SUM(amount),0) as total
            FROM transactions WHERE created_at>=datetime('now','-7 days')
            GROUP BY date(created_at) ORDER BY day""").fetchall()
        t = gen_csrf(); session['csrf_token'] = t
        return render_template('banker/dashboard.html',
            total_users=total_users,pending_kyc=pending_kyc,frozen_accts=frozen_accts,
            total_balance=total_balance,total_txns=total_txns,fraud_alerts=fraud_alerts,
            today_txns=today_txns,today_amount=today_amount,active_loans=active_loans,
            total_loan_portfolio=total_loan_portfolio,open_tickets=open_tickets,
            recent_fraud=recent_fraud,recent_users=recent_users,recent_txns=recent_txns,
            daily_chart=daily_chart,csrf_token=t)
    finally: conn.close()

# ── Users ─────────────────────────────────────────────────────────────────────
@banker_bp.route('/banker/users')
@banker_required
def users():
    conn = get_db()
    try:
        q = request.args.get('q','').strip()
        kyc = request.args.get('kyc','')
        frozen = request.args.get('frozen','')
        sql = """SELECT u.*,ba.account_number,ba.balance,ba.account_type FROM users u
            JOIN bank_accounts ba ON ba.user_id=u.id WHERE u.role='user'"""
        params = []
        if q: sql+=" AND (u.full_name LIKE ? OR u.aadhaar LIKE ? OR ba.account_number LIKE ? OR u.email LIKE ?)"; params+=[f'%{q}%']*4
        if kyc: sql+=" AND u.kyc_status=?"; params.append(kyc)
        if frozen: sql+=" AND u.is_frozen=?"; params.append(int(frozen))
        sql+=" ORDER BY u.created_at DESC"
        rows = conn.execute(sql,params).fetchall()
        t = gen_csrf(); session['csrf_token'] = t
        return render_template('banker/users.html',users=rows,search=q,kyc_filter=kyc,frozen_filter=frozen,csrf_token=t)
    finally: conn.close()

# ── User Detail ───────────────────────────────────────────────────────────────
@banker_bp.route('/banker/user/<int:uid>')
@banker_required
def user_detail(uid):
    conn = get_db()
    try:
        user = conn.execute("""SELECT u.*,ba.account_number,ba.balance,ba.account_type,ba.ifsc_code,ba.branch
            FROM users u JOIN bank_accounts ba ON ba.user_id=u.id WHERE u.id=?""",(uid,)).fetchone()
        if not user: return redirect(url_for('banker.users'))
        txns = conn.execute("""SELECT * FROM transactions WHERE from_account=? OR to_account=?
            ORDER BY created_at DESC LIMIT 30""",(user['account_number'],user['account_number'])).fetchall()
        loans = conn.execute("SELECT * FROM loan_applications WHERE user_id=? ORDER BY applied_at DESC",(uid,)).fetchall()
        fds = conn.execute("SELECT * FROM fixed_deposits WHERE user_id=? ORDER BY created_at DESC",(uid,)).fetchall()
        tickets = conn.execute("SELECT * FROM support_tickets WHERE user_id=? ORDER BY created_at DESC",(uid,)).fetchall()
        t = gen_csrf(); session['csrf_token'] = t
        return render_template('banker/user_detail.html',user=user,txns=txns,loans=loans,fds=fds,tickets=tickets,csrf_token=t)
    finally: conn.close()

# ── KYC Action ────────────────────────────────────────────────────────────────
@banker_bp.route('/banker/kyc/<int:uid>/<action>', methods=['POST'])
@banker_required
def kyc_action(uid, action):
    data = request.get_json() or request.form
    if not check_csrf(session.get('csrf_token',''),data.get('csrf_token','')):
        return jsonify({"success":False,"error":"Invalid CSRF."}),403
    if action not in ('approve','reject'): return jsonify({"success":False,"error":"Invalid."}),400
    status = 'Approved' if action=='approve' else 'Rejected'
    conn = get_db()
    try:
        user = conn.execute("SELECT * FROM users WHERE id=?",(uid,)).fetchone()
        if not user: return jsonify({"success":False,"error":"User not found."}),404
        conn.execute("UPDATE users SET kyc_status=?,updated_at=datetime('now') WHERE id=?",(status,uid))
        push_notification(conn,uid,f"KYC {status}",
            f"Your KYC has been {status.lower()} by the bank.","success" if status=='Approved' else "error")
        conn.commit()
        audit_log(conn,session['user_id'],f"KYC_{status.upper()}",f"user_id={uid}",ip())
        return jsonify({"success":True,"message":f"KYC {status} for {user['full_name']}."})
    except Exception as e: conn.rollback(); return jsonify({"success":False,"error":str(e)}),500
    finally: conn.close()

# ── Freeze / Unfreeze ─────────────────────────────────────────────────────────
@banker_bp.route('/banker/freeze/<int:uid>', methods=['POST'])
@banker_required
def toggle_freeze(uid):
    data = request.get_json() or request.form
    if not check_csrf(session.get('csrf_token',''),data.get('csrf_token','')):
        return jsonify({"success":False,"error":"Invalid CSRF."}),403
    conn = get_db()
    try:
        user = conn.execute("SELECT * FROM users WHERE id=?",(uid,)).fetchone()
        if not user: return jsonify({"success":False,"error":"User not found."}),404
        new_state = 0 if user['is_frozen'] else 1
        label = "Frozen" if new_state else "Unfrozen"
        conn.execute("UPDATE users SET is_frozen=? WHERE id=?",(new_state,uid))
        push_notification(conn,uid,f"Account {label}",
            f"Your account has been {label.lower()} by the bank. Contact support.","error" if new_state else "success")
        conn.commit()
        audit_log(conn,session['user_id'],f"ACCOUNT_{label.upper()}",f"user_id={uid}",ip())
        return jsonify({"success":True,"frozen":bool(new_state),"message":f"Account {label.lower()}."})
    except Exception as e: conn.rollback(); return jsonify({"success":False,"error":str(e)}),500
    finally: conn.close()

# ── Unlock ─────────────────────────────────────────────────────────────────────
@banker_bp.route('/banker/unlock/<int:uid>', methods=['POST'])
@banker_required
def unlock(uid):
    data = request.get_json() or request.form
    if not check_csrf(session.get('csrf_token',''),data.get('csrf_token','')):
        return jsonify({"success":False,"error":"Invalid CSRF."}),403
    conn = get_db()
    try:
        conn.execute("UPDATE users SET is_locked=0,failed_attempts=0 WHERE id=?",(uid,))
        push_notification(conn,uid,"Account Unlocked","Your account has been unlocked. You can now login.","success")
        conn.commit()
        audit_log(conn,session['user_id'],"ACCOUNT_UNLOCK",f"user_id={uid}",ip())
        return jsonify({"success":True,"message":"Account unlocked."})
    except Exception as e: conn.rollback(); return jsonify({"success":False,"error":str(e)}),500
    finally: conn.close()

# ── Banker Deposit to user account ───────────────────────────────────────────
@banker_bp.route('/banker/credit/<int:uid>', methods=['POST'])
@banker_required
def credit_account(uid):
    data = request.get_json() or request.form
    if not check_csrf(session.get('csrf_token',''),data.get('csrf_token','')):
        return jsonify({"success":False,"error":"Invalid CSRF."}),403
    amount = float(data.get('amount',0))
    reason = data.get('reason','Bank Credit').strip()
    if amount<=0 or amount>10000000: return jsonify({"success":False,"error":"Invalid amount."})
    conn = get_db()
    try:
        acc = conn.execute("SELECT * FROM bank_accounts WHERE user_id=?",(uid,)).fetchone()
        if not acc: return jsonify({"success":False,"error":"Account not found."}),404
        new_bal = acc['balance']+amount
        txn_id = gen_txn_id()
        conn.execute("UPDATE bank_accounts SET balance=? WHERE user_id=?",(new_bal,uid))
        conn.execute("""INSERT INTO transactions (txn_id,to_account,txn_type,amount,balance_after,description,status,ip_address)
            VALUES (?,?,'Credit',?,?,?,?,?)""",(txn_id,acc['account_number'],amount,new_bal,reason,'Success',ip()))
        push_notification(conn,uid,"Account Credited",f"Rs.{amount:,.2f} credited by bank. Reason: {reason}","success")
        conn.commit()
        audit_log(conn,session['user_id'],"BANKER_CREDIT",f"Rs.{amount} to user_id={uid}",ip())
        return jsonify({"success":True,"new_balance":new_bal,"message":f"Rs.{amount:,.2f} credited to account."})
    except Exception as e: conn.rollback(); return jsonify({"success":False,"error":str(e)}),500
    finally: conn.close()

# ── Banker Debit from user account ───────────────────────────────────────────
@banker_bp.route('/banker/debit/<int:uid>', methods=['POST'])
@banker_required
def debit_account(uid):
    data = request.get_json() or request.form
    if not check_csrf(session.get('csrf_token',''),data.get('csrf_token','')):
        return jsonify({"success":False,"error":"Invalid CSRF."}),403
    amount = float(data.get('amount',0))
    reason = data.get('reason','Bank Debit').strip()
    if amount<=0: return jsonify({"success":False,"error":"Invalid amount."})
    conn = get_db()
    try:
        acc = conn.execute("SELECT * FROM bank_accounts WHERE user_id=?",(uid,)).fetchone()
        if not acc: return jsonify({"success":False,"error":"Account not found."}),404
        if amount>acc['balance']: return jsonify({"success":False,"error":"Insufficient balance."})
        new_bal = acc['balance']-amount
        txn_id = gen_txn_id()
        conn.execute("UPDATE bank_accounts SET balance=? WHERE user_id=?",(new_bal,uid))
        conn.execute("""INSERT INTO transactions (txn_id,from_account,txn_type,amount,balance_after,description,status,ip_address)
            VALUES (?,?,'Debit',?,?,?,?,?)""",(txn_id,acc['account_number'],amount,new_bal,reason,'Success',ip()))
        push_notification(conn,uid,"Account Debited",f"Rs.{amount:,.2f} debited by bank. Reason: {reason}","warning")
        conn.commit()
        audit_log(conn,session['user_id'],"BANKER_DEBIT",f"Rs.{amount} from user_id={uid}",ip())
        return jsonify({"success":True,"new_balance":new_bal,"message":f"Rs.{amount:,.2f} debited from account."})
    except Exception as e: conn.rollback(); return jsonify({"success":False,"error":str(e)}),500
    finally: conn.close()

# ── Fraud Logs ─────────────────────────────────────────────────────────────────
@banker_bp.route('/banker/fraud')
@banker_required
def fraud_logs():
    conn = get_db()
    try:
        logs = conn.execute("""SELECT fl.*,COALESCE(t.txn_id,'N/A') as txn_id,
                COALESCE(t.amount,0) as amount,COALESCE(t.txn_type,'N/A') as txn_type,
                COALESCE(t.from_account,'') as from_acct
            FROM fraud_logs fl LEFT JOIN transactions t ON t.id=fl.transaction_id
            ORDER BY fl.created_at DESC""").fetchall()
        t = gen_csrf(); session['csrf_token'] = t
        return render_template('banker/fraud.html',fraud_logs=logs,csrf_token=t)
    finally: conn.close()

@banker_bp.route('/banker/fraud/resolve/<int:lid>', methods=['POST'])
@banker_required
def resolve_fraud(lid):
    data = request.get_json() or request.form
    if not check_csrf(session.get('csrf_token',''),data.get('csrf_token','')):
        return jsonify({"success":False,"error":"Invalid CSRF."}),403
    conn = get_db()
    try:
        conn.execute("UPDATE fraud_logs SET is_resolved=1,resolved_by=?,resolved_at=datetime('now') WHERE id=?",(session['user_id'],lid))
        conn.commit()
        audit_log(conn,session['user_id'],"FRAUD_RESOLVED",f"log_id={lid}",ip())
        return jsonify({"success":True,"message":"Marked as resolved."})
    except Exception as e: conn.rollback(); return jsonify({"success":False,"error":str(e)}),500
    finally: conn.close()

# ── Audit Logs ─────────────────────────────────────────────────────────────────
@banker_bp.route('/banker/audit')
@banker_required
def audit_logs_view():
    conn = get_db()
    try:
        action_filter = request.args.get('action','')
        sql = "SELECT al.*,u.full_name,u.aadhaar FROM audit_logs al LEFT JOIN users u ON u.id=al.user_id"
        params = []
        if action_filter: sql+=" WHERE al.action LIKE ?"; params.append(f'%{action_filter}%')
        sql+=" ORDER BY al.created_at DESC LIMIT 300"
        logs = conn.execute(sql,params).fetchall()
        return render_template('banker/audit.html',audit_logs=logs,action_filter=action_filter)
    finally: conn.close()

# ── Reports ────────────────────────────────────────────────────────────────────
@banker_bp.route('/banker/reports')
@banker_required
def reports():
    conn = get_db()
    try:
        period = request.args.get('period','7')
        daily = conn.execute("""SELECT date(created_at) as day,COUNT(*) as cnt,COALESCE(SUM(amount),0) as total
            FROM transactions WHERE created_at>=datetime('now',?) GROUP BY date(created_at) ORDER BY day""",
            (f'-{period} days',)).fetchall()
        by_type = conn.execute("""SELECT txn_type,COUNT(*) as cnt,COALESCE(SUM(amount),0) as total
            FROM transactions GROUP BY txn_type ORDER BY total DESC""").fetchall()
        top_accts = conn.execute("""SELECT u.full_name,ba.account_number,ba.balance,ba.account_type
            FROM bank_accounts ba JOIN users u ON u.id=ba.user_id
            WHERE u.role='user' ORDER BY ba.balance DESC LIMIT 10""").fetchall()
        kyc_stats = conn.execute("""SELECT kyc_status,COUNT(*) as cnt FROM users
            WHERE role='user' GROUP BY kyc_status""").fetchall()
        loan_stats = conn.execute("""SELECT status,COUNT(*) as cnt,COALESCE(SUM(amount_requested),0) as total
            FROM loan_applications GROUP BY status""").fetchall()
        total_dep = conn.execute("SELECT COALESCE(SUM(amount),0) FROM transactions WHERE txn_type='Deposit' AND date(created_at)=date('now')").fetchone()[0]
        total_with = conn.execute("SELECT COALESCE(SUM(amount),0) FROM transactions WHERE txn_type='Withdraw' AND date(created_at)=date('now')").fetchone()[0]
        total_trf = conn.execute("SELECT COALESCE(SUM(amount),0) FROM transactions WHERE txn_type='Transfer' AND date(created_at)=date('now')").fetchone()[0]
        return render_template('banker/reports.html',daily_data=daily,by_type=by_type,
            top_accts=top_accts,kyc_stats=kyc_stats,loan_stats=loan_stats,period=period,
            today_dep=total_dep,today_with=total_with,today_trf=total_trf)
    finally: conn.close()

# ── Reports CSV Export ─────────────────────────────────────────────────────────
@banker_bp.route('/banker/reports/export')
@banker_required
def export_report():
    rtype = request.args.get('type','transactions')
    conn = get_db()
    try:
        out = io.StringIO()
        writer = csv.writer(out)
        if rtype=='transactions':
            writer.writerow(['Date','TXN ID','Type','Amount','From','To','Description','Status','Fraud'])
            rows = conn.execute("SELECT * FROM transactions ORDER BY created_at DESC LIMIT 10000").fetchall()
            for r in rows:
                writer.writerow([r['created_at'],r['txn_id'],r['txn_type'],r['amount'],
                    r['from_account'] or '',r['to_account'] or '',r['description'] or '',r['status'],
                    'Yes' if r['fraud_flag'] else 'No'])
            fname = 'transactions_report.csv'
        elif rtype=='users':
            writer.writerow(['ID','Name','Aadhaar','Mobile','Email','Account','Balance','KYC','Frozen','Created'])
            rows = conn.execute("""SELECT u.*,ba.account_number,ba.balance FROM users u
                LEFT JOIN bank_accounts ba ON ba.user_id=u.id WHERE u.role='user'""").fetchall()
            for r in rows:
                writer.writerow([r['id'],r['full_name'],r['aadhaar'],r['mobile'],r['email'],
                    r['account_number'] or '',r['balance'] or 0,r['kyc_status'],
                    'Yes' if r['is_frozen'] else 'No',r['created_at']])
            fname = 'users_report.csv'
        elif rtype=='loans':
            writer.writerow(['Loan ID','User','Type','Amount','Tenure','Rate','EMI','Status','Applied'])
            rows = conn.execute("""SELECT la.*,u.full_name FROM loan_applications la
                JOIN users u ON u.id=la.user_id ORDER BY la.applied_at DESC""").fetchall()
            for r in rows:
                writer.writerow([r['loan_id'],r['full_name'],r['loan_type'],r['amount_requested'],
                    r['tenure_months'],r['interest_rate'],r['emi_amount'] or 0,r['status'],r['applied_at']])
            fname = 'loans_report.csv'
        elif rtype=='fraud':
            writer.writerow(['ID','Account','TXN ID','Reason','Severity','Score','Resolved','Date'])
            rows = conn.execute("""SELECT fl.*,COALESCE(t.txn_id,'N/A') as txn_id FROM fraud_logs fl
                LEFT JOIN transactions t ON t.id=fl.transaction_id ORDER BY fl.created_at DESC""").fetchall()
            for r in rows:
                writer.writerow([r['id'],r['account_number'],r['txn_id'],r['reason'],
                    r['severity'],r['risk_score'],'Yes' if r['is_resolved'] else 'No',r['created_at']])
            fname = 'fraud_report.csv'
        else:
            return jsonify({"error":"Unknown report type"}),400
        resp = make_response(out.getvalue())
        resp.headers['Content-Type'] = 'text/csv'
        resp.headers['Content-Disposition'] = f'attachment; filename={fname}'
        return resp
    finally: conn.close()

# ── Support Tickets ────────────────────────────────────────────────────────────
@banker_bp.route('/banker/support')
@banker_required
def support_tickets():
    conn = get_db()
    try:
        status_filter = request.args.get('status','')
        sql = """SELECT st.*,u.full_name,u.email FROM support_tickets st JOIN users u ON u.id=st.user_id"""
        params = []
        if status_filter: sql+=" WHERE st.status=?"; params.append(status_filter)
        sql+=" ORDER BY st.created_at DESC"
        tickets = conn.execute(sql,params).fetchall()
        t = gen_csrf(); session['csrf_token'] = t
        return render_template('banker/support.html',tickets=tickets,status_filter=status_filter,csrf_token=t)
    finally: conn.close()

@banker_bp.route('/banker/support/<int:tid>/respond', methods=['POST'])
@banker_required
def respond_ticket(tid):
    data = request.get_json() or request.form
    if not check_csrf(session.get('csrf_token',''),data.get('csrf_token','')):
        return jsonify({"success":False,"error":"Invalid CSRF."}),403
    response = data.get('response','').strip()
    status = data.get('status','Resolved')
    if not response: return jsonify({"success":False,"error":"Response required."})
    conn = get_db()
    try:
        ticket = conn.execute("SELECT * FROM support_tickets WHERE id=?",(tid,)).fetchone()
        if not ticket: return jsonify({"success":False,"error":"Ticket not found."}),404
        conn.execute("""UPDATE support_tickets SET response=?,status=?,updated_at=datetime('now') WHERE id=?""",
            (response,status,tid))
        push_notification(conn,ticket['user_id'],f"Ticket {ticket['ticket_id']} Updated",
            f"Your ticket has been responded to. Status: {status}","info")
        conn.commit()
        audit_log(conn,session['user_id'],"TICKET_RESPOND",f"ticket_id={tid}",ip())
        return jsonify({"success":True,"message":"Response sent."})
    except Exception as e: conn.rollback(); return jsonify({"success":False,"error":str(e)}),500
    finally: conn.close()
