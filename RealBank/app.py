from flask import Flask, redirect, url_for, session, render_template
from datetime import timedelta
import os

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY','securebank-v4-2024-change-in-prod')
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=30)
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

from routes.auth     import auth_bp
from routes.customer import customer_bp
from routes.banker   import banker_bp
from routes.loans    import loan_bp

app.register_blueprint(auth_bp)
app.register_blueprint(customer_bp)
app.register_blueprint(banker_bp)
app.register_blueprint(loan_bp)

with app.app_context():
    from models.database import init_db
    init_db()

@app.route('/')
def index():
    if 'user_id' not in session:
        return redirect(url_for('auth.login'))
    if session.get('role') == 'banker':
        return redirect(url_for('banker.dashboard'))
    return redirect(url_for('customer.dashboard'))

@app.errorhandler(404)
def e404(e): return render_template('errors/404.html'), 404
@app.errorhandler(500)
def e500(e): return render_template('errors/500.html'), 500
@app.errorhandler(429)
def e429(e): return render_template('errors/429.html'), 429

if __name__ == '__main__':
    print("\n"+"="*58)
    print("  SecureBank v4 — Complete Real Banking System")
    print("  URL    : http://127.0.0.1:5000")
    print("  Banker : 000000000000 / Admin@1234")
    print("="*58+"\n")
    app.run(debug=True, host='127.0.0.1', port=5000)
