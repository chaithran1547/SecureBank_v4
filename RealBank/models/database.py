import sqlite3, os

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'securebank.db')

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn

def init_db():
    conn = get_db()
    c = conn.cursor()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        full_name TEXT NOT NULL,
        aadhaar TEXT NOT NULL UNIQUE,
        pan TEXT,
        mobile TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        dob TEXT,
        gender TEXT,
        address TEXT,
        city TEXT,
        state TEXT,
        pincode TEXT,
        role TEXT NOT NULL DEFAULT 'user',
        kyc_status TEXT NOT NULL DEFAULT 'Pending',
        is_frozen INTEGER NOT NULL DEFAULT 0,
        is_locked INTEGER NOT NULL DEFAULT 0,
        failed_attempts INTEGER NOT NULL DEFAULT 0,
        last_login TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS bank_accounts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        account_number TEXT NOT NULL UNIQUE,
        account_type TEXT NOT NULL DEFAULT 'Savings',
        balance REAL NOT NULL DEFAULT 0.0,
        min_balance REAL NOT NULL DEFAULT 500.0,
        interest_rate REAL NOT NULL DEFAULT 3.5,
        ifsc_code TEXT NOT NULL DEFAULT 'SECB0001234',
        micr_code TEXT NOT NULL DEFAULT '400000001',
        branch TEXT NOT NULL DEFAULT 'Main Branch, Mumbai',
        is_active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        FOREIGN KEY (user_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS transactions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        txn_id TEXT NOT NULL UNIQUE,
        from_account TEXT,
        to_account TEXT,
        txn_type TEXT NOT NULL,
        amount REAL NOT NULL,
        balance_after REAL NOT NULL,
        description TEXT,
        category TEXT DEFAULT 'General',
        status TEXT NOT NULL DEFAULT 'Success',
        fraud_flag INTEGER NOT NULL DEFAULT 0,
        fraud_reason TEXT,
        ip_address TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS fraud_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        transaction_id INTEGER,
        account_number TEXT NOT NULL,
        reason TEXT NOT NULL,
        severity TEXT NOT NULL DEFAULT 'Medium',
        risk_score INTEGER NOT NULL DEFAULT 0,
        is_resolved INTEGER NOT NULL DEFAULT 0,
        resolved_by INTEGER,
        resolved_at TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        action TEXT NOT NULL,
        details TEXT,
        ip_address TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS rate_limits (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip_address TEXT NOT NULL,
        endpoint TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS loan_applications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        loan_id TEXT NOT NULL UNIQUE,
        user_id INTEGER NOT NULL,
        loan_type TEXT NOT NULL,
        amount_requested REAL NOT NULL,
        tenure_months INTEGER NOT NULL,
        purpose TEXT NOT NULL,
        employment_type TEXT NOT NULL,
        employer_name TEXT,
        monthly_income REAL NOT NULL,
        existing_emis REAL NOT NULL DEFAULT 0,
        credit_score INTEGER NOT NULL DEFAULT 700,
        interest_rate REAL NOT NULL DEFAULT 10.5,
        emi_amount REAL,
        amount_disbursed REAL DEFAULT 0,
        amount_remaining REAL DEFAULT 0,
        emis_paid INTEGER DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'Pending',
        banker_remarks TEXT,
        approved_by INTEGER,
        applied_at TEXT NOT NULL DEFAULT (datetime('now')),
        reviewed_at TEXT,
        disbursed_at TEXT,
        next_emi_date TEXT,
        FOREIGN KEY (user_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS loan_repayments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        loan_id INTEGER NOT NULL,
        txn_id TEXT NOT NULL UNIQUE,
        emi_number INTEGER NOT NULL,
        amount_paid REAL NOT NULL,
        principal_part REAL NOT NULL,
        interest_part REAL NOT NULL,
        penalty REAL NOT NULL DEFAULT 0,
        balance_after REAL NOT NULL,
        paid_at TEXT NOT NULL DEFAULT (datetime('now')),
        FOREIGN KEY (loan_id) REFERENCES loan_applications(id)
    );
    CREATE TABLE IF NOT EXISTS fixed_deposits (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        fd_id TEXT NOT NULL UNIQUE,
        user_id INTEGER NOT NULL,
        account_number TEXT NOT NULL,
        principal REAL NOT NULL,
        interest_rate REAL NOT NULL,
        tenure_months INTEGER NOT NULL,
        maturity_amount REAL NOT NULL,
        status TEXT NOT NULL DEFAULT 'Active',
        start_date TEXT NOT NULL DEFAULT (date('now')),
        maturity_date TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        FOREIGN KEY (user_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS beneficiaries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        account_number TEXT NOT NULL,
        bank_name TEXT NOT NULL DEFAULT 'SecureBank',
        ifsc_code TEXT NOT NULL DEFAULT 'SECB0001234',
        nickname TEXT,
        is_active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        FOREIGN KEY (user_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS notifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        message TEXT NOT NULL,
        type TEXT NOT NULL DEFAULT 'info',
        is_read INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        FOREIGN KEY (user_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS support_tickets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ticket_id TEXT NOT NULL UNIQUE,
        user_id INTEGER NOT NULL,
        subject TEXT NOT NULL,
        description TEXT NOT NULL,
        category TEXT NOT NULL DEFAULT 'General',
        priority TEXT NOT NULL DEFAULT 'Medium',
        status TEXT NOT NULL DEFAULT 'Open',
        response TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        updated_at TEXT NOT NULL DEFAULT (datetime('now')),
        FOREIGN KEY (user_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS cheque_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        account_number TEXT NOT NULL,
        leaves INTEGER NOT NULL DEFAULT 25,
        status TEXT NOT NULL DEFAULT 'Requested',
        requested_at TEXT NOT NULL DEFAULT (datetime('now')),
        dispatched_at TEXT,
        FOREIGN KEY (user_id) REFERENCES users(id)
    );
    """)
    from utils.security import hash_password
    if not c.execute("SELECT id FROM users WHERE role='banker' LIMIT 1").fetchone():
        ph = hash_password("Admin@1234")
        c.execute("""INSERT INTO users
            (full_name,aadhaar,pan,mobile,email,password_hash,role,kyc_status,city,state)
            VALUES (?,?,?,?,?,?,?,?,?,?)""",
            ("Bank Administrator","000000000000","ADMIN0000A","9999999999",
             "admin@securebank.in",ph,"banker","Approved","Mumbai","Maharashtra"))
        uid = c.lastrowid
        c.execute("""INSERT INTO bank_accounts
            (user_id,account_number,account_type,balance,min_balance,interest_rate)
            VALUES (?,?,?,?,?,?)""",
            (uid,"ADMIN000000001","Admin",999999999.0,0.0,0.0))
        conn.commit()
        print("[DB] Admin banker created")
    conn.commit()
    conn.close()
    print("[DB] Ready")
