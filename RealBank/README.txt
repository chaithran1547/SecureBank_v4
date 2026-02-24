╔══════════════════════════════════════════════════════════╗
║         SecureBank v4 — Complete Banking System          ║
╚══════════════════════════════════════════════════════════╝

SETUP
------
1. Install Python 3.9+
2. pip install flask
3. python app.py
4. Open http://127.0.0.1:5000

DEFAULT LOGIN
--------------
  Banker: Aadhaar = 000000000000 | Password = Admin@1234

FEATURES
---------
CUSTOMER PANEL:
  ✓ Dashboard with real-time balance
  ✓ Deposit, Withdraw, Fund Transfer
  ✓ Transaction history with CSV download & print
  ✓ EMI Calculator & Loan Application (8 loan types)
  ✓ Pay EMI — amount auto-credited/debited from account
  ✓ Fixed Deposits (5.5%-7.75% based on tenure)
  ✓ Beneficiary Management (quick transfer)
  ✓ Support Tickets
  ✓ Notifications (real-time alerts)

BANKER PANEL:
  ✓ Comprehensive dashboard with fraud alerts & stats
  ✓ Customer management (view/search/filter)
  ✓ KYC Approve/Reject
  ✓ Freeze/Unfreeze/Unlock accounts
  ✓ Credit/Debit customer accounts directly
  ✓ Loan management (Approve → Disburse → auto-credit)
  ✓ Fraud detection center (resolve alerts)
  ✓ Reports & Analytics (with CSV export & print)
  ✓ Audit trail
  ✓ Support ticket management

SECURITY:
  ✓ PBKDF2-SHA256 password hashing (260,000 rounds)
  ✓ CSRF protection on all forms
  ✓ Rate limiting (10 login attempts / 5 min)
  ✓ Account lockout after 3 failed attempts
  ✓ Real-time fraud detection (velocity, off-hours, IP change)
  ✓ Session timeout (30 minutes)
  ✓ Comprehensive audit logging

PROJECT STRUCTURE:
  app.py                   Main Flask application
  securebank.db            SQLite database (auto-created)
  models/database.py       All 12 database tables
  routes/
    auth.py                Login, Register, Logout
    customer.py            Dashboard, Deposit, Withdraw, Transfer, FD, Beneficiaries
    banker.py              Admin panel, KYC, Freeze, Reports, Audit
    loans.py               Loan applications, EMI, Disbursement
  utils/security.py        Hashing, CSRF, audit logging
  ml_model/fraud_detection.py  Fraud scoring engine
  templates/
    base.html              Master layout with sidebar
    login.html / register.html
    customer/              11 customer templates
    banker/                9 banker templates
    errors/                Error pages
