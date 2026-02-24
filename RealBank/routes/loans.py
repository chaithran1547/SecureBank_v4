import math
from flask import Blueprint, render_template, request, session, redirect, url_for, jsonify
from functools import wraps
from models.database import get_db
from utils.security import gen_csrf, check_csrf, gen_loan_id, gen_txn_id, audit_log, push_notification

loan_bp = Blueprint('loans', __name__)
def ip(): return request.headers.get('X-Forwarded-For', request.remote_addr)

LOAN_TYPES = {
    'Personal Loan':  {'rate':10.5,'max':500000,  'min_t':12,'max_t':60},
    'Home Loan':      {'rate':8.5, 'max':10000000,'min_t':60,'max_t':360},
    'Car Loan':       {'rate':9.0, 'max':2000000, 'min_t':12,'max_t':84},
    'Education Loan': {'rate':7.5, 'max':2000000, 'min_t':12,'max_t':120},
    'Business Loan':  {'rate':12.0,'max':5000000, 'min_t':12,'max_t':84},
    'Gold Loan':      {'rate':9.5, 'max':1000000, 'min_t':3, 'max_t':36},
    'Two Wheeler':    {'rate':13.5,'max':500000,  'min_t':12,'max_t':60},
    'Medical Loan':   {'rate':11.0,'max':1000000, 'min_t':6, 'max_t':60},
}

def calc_emi(principal, annual_rate, months):
    r = annual_rate/12/100
    if r==0: return round(principal/months,2)
    emi = principal*r*((1+r)**months)/(((1+r)**months)-1)
    return round(emi,2)

def login_required(f):
    @wraps(f)
    def d(*a,**kw):
        if 'user_id' not in session: return redirect(url_for('auth.login'))
        return f(*a,**kw)
    return d

def banker_required(f):
    @wraps(f)
    def d(*a,**kw):
        if 'user_id' not in session or session.get('role')!='banker': return redirect(url_for('auth.login'))
        return f(*a,**kw)
    return d

# ── Customer: My Loans ─────────────────────────────────────────────────────────
@loan_bp.route('/loans')
@login_required
def my_loans():
    conn = get_db()
    try:
        loans = conn.execute("SELECT * FROM loan_applications WHERE user_id=? ORDER BY applied_at DESC",(session['user_id'],)).fetchall()
        user = conn.execute("""SELECT u.*,ba.account_number,ba.balance FROM users u
            JOIN bank_accounts ba ON ba.user_id=u.id WHERE u.id=?""",(session['user_id'],)).fetchone()
        return render_template('customer/loans.html',loans=loans,loan_types=LOAN_TYPES,user=user)
    finally: conn.close()

# ── Customer: Apply ────────────────────────────────────────────────────────────
@loan_bp.route('/loans/apply',methods=['GET','POST'])
@login_required
def apply_loan():
    if session.get('role')=='banker': return redirect(url_for('banker.dashboard'))
    if request.method=='GET':
        t = gen_csrf(); session['csrf_token'] = t
        conn = get_db()
        try:
            user = conn.execute("""SELECT u.*,ba.account_number,ba.balance FROM users u
                JOIN bank_accounts ba ON ba.user_id=u.id WHERE u.id=?""",(session['user_id'],)).fetchone()
            return render_template('customer/loan_apply.html',loan_types=LOAN_TYPES,csrf_token=t,user=user)
        finally: conn.close()
    data = request.get_json() or {}
    if not check_csrf(session.get('csrf_token',''),data.get('csrf_token','')):
        return jsonify({"success":False,"error":"Invalid CSRF."}),403
    loan_type   = data.get('loan_type','')
    amount      = float(data.get('amount',0))
    tenure      = int(data.get('tenure',0))
    purpose     = data.get('purpose','').strip()
    emp_type    = data.get('employment_type','').strip()
    employer    = data.get('employer_name','').strip()
    income      = float(data.get('monthly_income',0))
    existing    = float(data.get('existing_emis',0))
    credit_score= int(data.get('credit_score',700))
    if loan_type not in LOAN_TYPES: return jsonify({"success":False,"error":"Invalid loan type."})
    cfg = LOAN_TYPES[loan_type]
    if amount<=0 or amount>cfg['max']: return jsonify({"success":False,"error":f"Amount: Rs.1 - Rs.{cfg['max']:,}"})
    if tenure<cfg['min_t'] or tenure>cfg['max_t']: return jsonify({"success":False,"error":f"Tenure: {cfg['min_t']}-{cfg['max_t']} months"})
    if not purpose: return jsonify({"success":False,"error":"Enter purpose."})
    if not emp_type: return jsonify({"success":False,"error":"Select employment type."})
    if income<=0: return jsonify({"success":False,"error":"Enter monthly income."})
    conn = get_db()
    try:
        user = conn.execute("SELECT * FROM users WHERE id=?",(session['user_id'],)).fetchone()
        if user['kyc_status']!='Approved': return jsonify({"success":False,"error":"KYC approval required."})
        existing_active = conn.execute("""SELECT COUNT(*) FROM loan_applications
            WHERE user_id=? AND status IN ('Pending','Approved','Disbursed')""",(session['user_id'],)).fetchone()[0]
        if existing_active>=2: return jsonify({"success":False,"error":"Max 2 active loan applications allowed."})
        rate = cfg['rate']
        if credit_score>=750: rate -= 0.5
        elif credit_score<650: rate += 1.5
        emi = calc_emi(amount,rate,tenure)
        foir = (emi+existing)/income
        if foir>0.65: return jsonify({"success":False,"error":f"FOIR too high ({foir:.0%}). Reduce loan amount."})
        lid = gen_loan_id()
        conn.execute("""INSERT INTO loan_applications
            (loan_id,user_id,loan_type,amount_requested,tenure_months,purpose,
             employment_type,employer_name,monthly_income,existing_emis,credit_score,
             interest_rate,emi_amount,amount_remaining)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (lid,session['user_id'],loan_type,amount,tenure,purpose,
             emp_type,employer or None,income,existing,credit_score,rate,emi,amount))
        push_notification(conn,session['user_id'],"Loan Application Submitted",
            f"{loan_type} of Rs.{amount:,.0f} submitted. ID: {lid}. Processing in 2-3 days.","info")
        conn.commit()
        audit_log(conn,session['user_id'],"LOAN_APPLY",f"{loan_type} Rs.{amount:.0f}",ip())
        return jsonify({"success":True,"loan_id":lid,"emi":emi,"rate":rate,
                        "message":f"Application {lid} submitted! EMI: Rs.{emi:,.2f}/month"})
    except Exception as e: conn.rollback(); return jsonify({"success":False,"error":str(e)})
    finally: conn.close()

# ── Customer: Loan Detail + Pay EMI ───────────────────────────────────────────
@loan_bp.route('/loans/<int:lid>')
@login_required
def loan_detail(lid):
    conn = get_db()
    try:
        loan = conn.execute("SELECT * FROM loan_applications WHERE id=? AND user_id=?",(lid,session['user_id'])).fetchone()
        if not loan: return redirect(url_for('loans.my_loans'))
        repayments = conn.execute("SELECT * FROM loan_repayments WHERE loan_id=? ORDER BY emi_number",(lid,)).fetchall()
        user = conn.execute("""SELECT u.*,ba.account_number,ba.balance FROM users u
            JOIN bank_accounts ba ON ba.user_id=u.id WHERE u.id=?""",(session['user_id'],)).fetchone()
        t = gen_csrf(); session['csrf_token'] = t
        return render_template('customer/loan_detail.html',loan=loan,repayments=repayments,user=user,csrf_token=t)
    finally: conn.close()

@loan_bp.route('/loans/<int:lid>/pay-emi',methods=['POST'])
@login_required
def pay_emi(lid):
    data = request.get_json() or {}
    if not check_csrf(session.get('csrf_token',''),data.get('csrf_token','')):
        return jsonify({"success":False,"error":"Invalid CSRF."}),403
    conn = get_db()
    try:
        loan = conn.execute("SELECT * FROM loan_applications WHERE id=? AND user_id=?",(lid,session['user_id'])).fetchone()
        if not loan or loan['status']!='Disbursed': return jsonify({"success":False,"error":"Loan not active."})
        acct = conn.execute("SELECT * FROM bank_accounts WHERE user_id=?",(session['user_id'],)).fetchone()
        emi = loan['emi_amount']
        if acct['balance']<emi: return jsonify({"success":False,"error":f"Insufficient balance. EMI: Rs.{emi:,.2f}"})
        remaining = loan['amount_remaining']
        r_m = loan['interest_rate']/12/100
        interest_p = round(remaining*r_m,2)
        principal_p = round(emi-interest_p,2)
        new_remaining = max(0, round(remaining-principal_p,2))
        new_bal = acct['balance']-emi
        txn_id = gen_txn_id()
        paid_count = conn.execute("SELECT COUNT(*) FROM loan_repayments WHERE loan_id=?",(lid,)).fetchone()[0]
        conn.execute("UPDATE bank_accounts SET balance=? WHERE user_id=?",(new_bal,session['user_id']))
        conn.execute("""INSERT INTO loan_repayments (loan_id,txn_id,emi_number,amount_paid,principal_part,interest_part,balance_after)
            VALUES (?,?,?,?,?,?,?)""",(lid,txn_id,paid_count+1,emi,principal_p,interest_p,new_remaining))
        conn.execute("""INSERT INTO transactions (txn_id,from_account,txn_type,amount,balance_after,description,status,ip_address)
            VALUES (?,?,'EMI Payment',?,?,?,?,?)""",
            (txn_id,acct['account_number'],emi,new_bal,f"EMI #{paid_count+1} for {loan['loan_id']}","Success",ip()))
        if new_remaining<=0:
            conn.execute("UPDATE loan_applications SET status='Closed',amount_remaining=0,emis_paid=? WHERE id=?",(paid_count+1,lid))
            push_notification(conn,session['user_id'],"🎉 Loan Closed!",f"Loan {loan['loan_id']} fully repaid. Congratulations!","success")
            msg = "Loan fully repaid! Congratulations! 🎉"
        else:
            conn.execute("UPDATE loan_applications SET amount_remaining=?,emis_paid=? WHERE id=?",(new_remaining,paid_count+1,lid))
            push_notification(conn,session['user_id'],"EMI Paid",f"EMI #{paid_count+1} of Rs.{emi:,.2f} paid. Outstanding: Rs.{new_remaining:,.2f}","success")
            msg = f"EMI #{paid_count+1} paid! Outstanding: Rs.{new_remaining:,.2f}"
        conn.commit()
        audit_log(conn,session['user_id'],"EMI_PAID",f"Loan {lid} EMI #{paid_count+1}",ip())
        return jsonify({"success":True,"message":msg,"new_balance":new_bal,
                        "new_remaining":new_remaining,"emi_number":paid_count+1})
    except Exception as e: conn.rollback(); return jsonify({"success":False,"error":str(e)})
    finally: conn.close()

# ── EMI Calculator ─────────────────────────────────────────────────────────────
@loan_bp.route('/loans/calc-emi',methods=['POST'])
@login_required
def calc_emi_api():
    data = request.get_json() or {}
    amount = float(data.get('amount',0))
    rate = float(data.get('rate',10.5))
    months = int(data.get('tenure',12))
    if amount<=0 or months<=0: return jsonify({"success":False,"error":"Invalid."})
    emi = calc_emi(amount,rate,months)
    total = round(emi*months,2)
    return jsonify({"success":True,"emi":emi,"total":total,"interest":round(total-amount,2)})

# ── Banker: All Loans ──────────────────────────────────────────────────────────
@loan_bp.route('/banker/loans')
@banker_required
def banker_loans():
    conn = get_db()
    try:
        status = request.args.get('status','')
        loan_type = request.args.get('type','')
        sql = """SELECT la.*,u.full_name,u.aadhaar,u.mobile,ba.account_number,ba.balance
            FROM loan_applications la JOIN users u ON u.id=la.user_id
            JOIN bank_accounts ba ON ba.user_id=la.user_id WHERE 1=1"""
        params = []
        if status: sql+=" AND la.status=?"; params.append(status)
        if loan_type: sql+=" AND la.loan_type=?"; params.append(loan_type)
        sql+=" ORDER BY la.applied_at DESC"
        loans = conn.execute(sql,params).fetchall()
        counts = {r['status']:r['cnt'] for r in conn.execute("SELECT status,COUNT(*) as cnt FROM loan_applications GROUP BY status").fetchall()}
        t = gen_csrf(); session['csrf_token'] = t
        return render_template('banker/loans.html',loans=loans,status_counts=counts,
            current_status=status,current_type=loan_type,loan_types=LOAN_TYPES,csrf_token=t)
    finally: conn.close()

# ── Banker: Loan Detail ────────────────────────────────────────────────────────
@loan_bp.route('/banker/loans/<int:lid>')
@banker_required
def banker_loan_detail(lid):
    conn = get_db()
    try:
        loan = conn.execute("""SELECT la.*,u.full_name,u.email,u.mobile,u.aadhaar,
                ba.account_number,ba.balance,ba.ifsc_code
            FROM loan_applications la JOIN users u ON u.id=la.user_id
            JOIN bank_accounts ba ON ba.user_id=la.user_id WHERE la.id=?""",(lid,)).fetchone()
        if not loan: return redirect(url_for('loans.banker_loans'))
        repayments = conn.execute("SELECT * FROM loan_repayments WHERE loan_id=? ORDER BY emi_number",(lid,)).fetchall()
        t = gen_csrf(); session['csrf_token'] = t
        return render_template('banker/loan_detail.html',loan=loan,repayments=repayments,csrf_token=t,loan_types=LOAN_TYPES)
    finally: conn.close()

# ── Banker: Loan Action ────────────────────────────────────────────────────────
@loan_bp.route('/banker/loans/<int:lid>/action',methods=['POST'])
@banker_required
def banker_loan_action(lid):
    data = request.get_json() or {}
    action = data.get('action','')
    csrf = data.get('csrf_token','')
    if not check_csrf(session.get('csrf_token',''),csrf): return jsonify({"success":False,"error":"Invalid CSRF."}),403
    if action not in ('approve','reject','disburse'): return jsonify({"success":False,"error":"Invalid."}),400
    conn = get_db()
    try:
        loan = conn.execute("SELECT * FROM loan_applications WHERE id=?",(lid,)).fetchone()
        if not loan: return jsonify({"success":False,"error":"Loan not found."}),404
        remarks = data.get('remarks','').strip()
        if action=='approve':
            if loan['status']!='Pending': return jsonify({"success":False,"error":"Can only approve Pending loans."})
            conn.execute("""UPDATE loan_applications SET status='Approved',banker_remarks=?,
                approved_by=?,reviewed_at=datetime('now') WHERE id=?""",(remarks,session['user_id'],lid))
            push_notification(conn,loan['user_id'],"Loan Approved! ✅",
                f"Your {loan['loan_type']} of Rs.{loan['amount_requested']:,.0f} is approved! Disbursement pending.","success")
        elif action=='reject':
            if loan['status'] not in ('Pending','Approved'): return jsonify({"success":False,"error":"Cannot reject."})
            conn.execute("""UPDATE loan_applications SET status='Rejected',banker_remarks=?,
                approved_by=?,reviewed_at=datetime('now') WHERE id=?""",(remarks,session['user_id'],lid))
            push_notification(conn,loan['user_id'],"Loan Rejected",
                f"Your {loan['loan_type']} application has been rejected. Reason: {remarks or 'See banker remarks'}","error")
        elif action=='disburse':
            if loan['status']!='Approved': return jsonify({"success":False,"error":"Must be approved first."})
            amount = loan['amount_requested']
            # ✅ CREDIT amount to user's account
            acct = conn.execute("SELECT * FROM bank_accounts WHERE user_id=?",(loan['user_id'],)).fetchone()
            new_bal = acct['balance']+amount
            txn_id = gen_txn_id()
            conn.execute("UPDATE bank_accounts SET balance=? WHERE user_id=?",(new_bal,loan['user_id']))
            conn.execute("""INSERT INTO transactions (txn_id,to_account,txn_type,amount,balance_after,description,status,ip_address)
                VALUES (?,?,'Loan Disbursement',?,?,?,?,?)""",
                (txn_id,acct['account_number'],amount,new_bal,
                 f"Loan Disbursement — {loan['loan_id']} ({loan['loan_type']})","Success",ip()))
            from datetime import datetime,timedelta
            next_emi = (datetime.now()+timedelta(days=30)).strftime('%Y-%m-%d')
            conn.execute("""UPDATE loan_applications SET status='Disbursed',amount_disbursed=?,
                amount_remaining=?,disbursed_at=datetime('now'),next_emi_date=? WHERE id=?""",
                (amount,amount,next_emi,lid))
            push_notification(conn,loan['user_id'],"💰 Loan Disbursed!",
                f"Rs.{amount:,.0f} has been credited to your account! First EMI: Rs.{loan['emi_amount']:,.2f} due {next_emi}.","success")
        conn.commit()
        audit_log(conn,session['user_id'],f"LOAN_{action.upper()}",f"loan_id={lid}",ip())
        return jsonify({"success":True,"message":f"Loan {action}d successfully."})
    except Exception as e: conn.rollback(); return jsonify({"success":False,"error":str(e)})
    finally: conn.close()
