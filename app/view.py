import sqlite3
import re
import bcrypt
import random
import string
import secrets
import io
import os
import pyotp
import qrcode
import base64
from datetime import datetime, timedelta
from dotenv import load_dotenv
from flask import render_template, request, redirect, url_for, flash, session, send_file
from flask_mail import Message
from captcha.image import ImageCaptcha
from authlib.integrations.flask_client import OAuth
from app import app, mail

load_dotenv()

os.environ['OAUTHLIB_INSECURE_TRANSPORT'] = '1'

DB_NAME = 'users.db'

app.secret_key = os.getenv('FLASK_SECRET_KEY', 'fallback_secret_key')

oauth = OAuth(app)
github = oauth.register(
    name='github',
    client_id=os.getenv('GITHUB_CLIENT_ID'),
    client_secret=os.getenv('GITHUB_CLIENT_SECRET'),
    access_token_url='https://github.com/login/oauth/access_token',
    access_token_params=None,
    authorize_url='https://github.com/login/oauth/authorize',
    authorize_params=None,
    api_base_url='https://api.github.com/',
    client_kwargs={'scope': 'user:email'},
)

def init_db():
    with sqlite3.connect(DB_NAME, timeout=10) as conn:
        c = conn.cursor()
        c.execute('''CREATE TABLE IF NOT EXISTS users 
                     (id INTEGER PRIMARY KEY AUTOINCREMENT, 
                      username TEXT UNIQUE, 
                      password_hash BLOB,
                      is_active INTEGER DEFAULT 0,
                      activation_token TEXT,
                      failed_attempts INTEGER DEFAULT 0,
                      lockout_until TIMESTAMP,
                      totp_secret TEXT,
                      is_2fa_enabled INTEGER DEFAULT 0,
                      oauth_provider TEXT,
                      reset_token TEXT,
                      reset_token_expiry TIMESTAMP)''')
        
        c.execute('''CREATE TABLE IF NOT EXISTS login_logs
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      username TEXT,
                      ip_address TEXT,
                      attempt_time TIMESTAMP,
                      status TEXT)''')
        conn.commit()

init_db()

def log_attempt(username, ip, status):
    with sqlite3.connect(DB_NAME, timeout=10) as conn:
        c = conn.cursor()
        c.execute("INSERT INTO login_logs (username, ip_address, attempt_time, status) VALUES (?, ?, ?, ?)",
                  (username, ip, datetime.now(), status))
        conn.commit()

def validate_password(password):
    if len(password) < 8: return False
    if not re.search(r"[a-z]", password): return False
    if not re.search(r"[A-Z]", password): return False
    if not re.search(r"\d", password): return False
    if not re.search(r"[ !@#$%^&*()_+\-=\[\]{};':\\|,.<>/?]", password): return False
    return True

@app.route('/')
def index():
    return redirect(url_for('login'))

@app.route('/captcha_image')
def captcha_image():
    image = ImageCaptcha(width=280, height=90)
    captcha_text = ''.join(random.choices(string.ascii_uppercase + string.digits, k=4))
    session['captcha_code'] = captcha_text
    data = image.generate(captcha_text)
    return send_file(data, mimetype='image/png')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        user_captcha = request.form['captcha']

        correct_captcha = session.get('captcha_code')
        if not correct_captcha or user_captcha.upper() != correct_captcha:
            flash('Invalid CAPTCHA!', 'error')
            return redirect(url_for('register'))

        if not validate_password(password):
            flash('Password too weak.', 'error')
            return redirect(url_for('register'))

        hashed_pw = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())
        activation_token = secrets.token_urlsafe(32)

        try:
            with sqlite3.connect(DB_NAME, timeout=10) as conn:
                c = conn.cursor()
                c.execute("""INSERT INTO users (username, password_hash, is_active, activation_token, failed_attempts) 
                             VALUES (?, ?, 0, ?, 0)""", (username, hashed_pw, activation_token))
                conn.commit()

            activate_url = url_for('activate_account', token=activation_token, _external=True)
            try:
                msg = Message("Account Activation", recipients=[username])
                msg.body = f"Link: {activate_url}"
                mail.send(msg)
                flash(f'Email sent to {username}.', 'info')
            except Exception as e:
                print(f"\n>>> ACTIVATION LINK: {activate_url} <<<\n")
                flash('Email failed. Link in console.', 'warning')

            session.pop('captcha_code', None)
            return redirect(url_for('login'))

        except sqlite3.IntegrityError:
            flash('User exists.', 'error')
            return redirect(url_for('register'))

    return render_template('register.html')

@app.route('/activate/<token>')
def activate_account(token):
    with sqlite3.connect(DB_NAME, timeout=10) as conn:
        c = conn.cursor()
        c.execute("SELECT id FROM users WHERE activation_token = ?", (token,))
        user = c.fetchone()
        
        if user:
            c.execute("UPDATE users SET is_active = 1, activation_token = NULL WHERE id = ?", (user[0],))
            conn.commit()
            flash('Account activated!', 'success')
        else:
            flash('Invalid link.', 'error')
    return redirect(url_for('login'))


@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        username = request.form['username']
        
        with sqlite3.connect(DB_NAME, timeout=10) as conn:
            c = conn.cursor()
            c.execute("SELECT id FROM users WHERE username = ?", (username,))
            user = c.fetchone()
            
            if user:
                token = secrets.token_urlsafe(32)
                expiry = datetime.now() + timedelta(minutes=15)
                
                c.execute("UPDATE users SET reset_token = ?, reset_token_expiry = ? WHERE id = ?", 
                          (token, expiry, user[0]))
                conn.commit()
                
                reset_url = url_for('reset_password', token=token, _external=True)
                
                try:
                    msg = Message("Password Reset Request", recipients=[username])
                    msg.body = f"To reset your password, click here (valid for 15 mins): {reset_url}"
                    mail.send(msg)
                    flash(f'Reset link sent to {username}', 'info')
                except Exception as e:
                    print(f"\n>>> RESET LINK: {reset_url} <<<\n")
                    flash('Email failed. Link in console.', 'warning')
            else:
                flash(f'If {username} exists, a reset link has been sent.', 'info')
                
        return redirect(url_for('login'))
        
    return render_template('forgot_password.html')

@app.route('/reset-password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    if request.method == 'POST':
        password = request.form['password']
        
        if not validate_password(password):
            flash('Password too weak.', 'error')
            return redirect(request.url) 

        with sqlite3.connect(DB_NAME, timeout=10) as conn:
            c = conn.cursor()
            c.execute("SELECT id, reset_token_expiry FROM users WHERE reset_token = ?", (token,))
            user = c.fetchone()
            
            if not user:
                flash('Invalid or expired token.', 'error')
                return redirect(url_for('login'))
            
            user_id = user[0]
            expiry_str = user[1]
            
            expiry_time = datetime.strptime(expiry_str, '%Y-%m-%d %H:%M:%S.%f')
            if datetime.now() > expiry_time:
                flash('Token has expired. Please request a new one.', 'error')
                return redirect(url_for('forgot_password'))
            
            hashed_pw = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())
            c.execute("UPDATE users SET password_hash = ?, reset_token = NULL, reset_token_expiry = NULL WHERE id = ?", 
                      (hashed_pw, user_id))
            conn.commit()
            
            flash('Password has been reset successfully. Please login.', 'success')
            return redirect(url_for('login'))

    return render_template('reset_password.html')

@app.route('/login/github')
def login_github():
    return github.authorize_redirect(url_for('authorize_github', _external=True))

@app.route('/authorize/github')
def authorize_github():
    try:
        token = github.authorize_access_token()
        resp = github.get('user').json()
        github_username = resp.get('login')
        
        if not github_username:
            flash('Could not fetch GitHub user details.', 'error')
            return redirect(url_for('login'))

        with sqlite3.connect(DB_NAME, timeout=10) as conn:
            c = conn.cursor()
            c.execute("SELECT id, is_2fa_enabled FROM users WHERE username = ?", (github_username,))
            user_data = c.fetchone()

            if user_data:
                user_id = user_data[0]
                is_2fa = user_data[1]
                if is_2fa == 1:
                    session['pre_2fa_user_id'] = user_id
                    return redirect(url_for('verify_2fa'))
                session['user_id'] = user_id
                log_attempt(github_username, request.remote_addr, "SUCCESS (GitHub)")
                return redirect(url_for('profile'))
            else:
                dummy_hash = bcrypt.hashpw(b'oauth_user', bcrypt.gensalt())
                c.execute("""INSERT INTO users (username, password_hash, is_active, failed_attempts, oauth_provider) 
                             VALUES (?, ?, 1, 0, 'github')""", (github_username, dummy_hash))
                user_id = c.lastrowid
                conn.commit()
                session['user_id'] = user_id
                log_attempt(github_username, request.remote_addr, "REGISTER (GitHub)")
                return redirect(url_for('profile'))

    except Exception as e:
        flash(f'OAuth Error: {str(e)}', 'error')
        return redirect(url_for('login'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password_candidate = request.form['password']
        user_ip = request.remote_addr

        with sqlite3.connect(DB_NAME, timeout=10) as conn:
            c = conn.cursor()
            c.execute("""SELECT id, password_hash, is_active, failed_attempts, lockout_until, is_2fa_enabled 
                         FROM users WHERE username = ?""", (username,))
            user_data = c.fetchone()

        if user_data is None:
            log_attempt(username, user_ip, "FAILURE - User not found")
            flash('Invalid credentials.', 'error')
            return redirect(url_for('login'))

        user_id, stored_hash, is_active, failed_attempts, lockout_until, is_2fa_enabled = user_data

        if lockout_until:
            lockout_time = datetime.strptime(lockout_until, '%Y-%m-%d %H:%M:%S.%f')
            if datetime.now() < lockout_time:
                flash('Account locked.', 'error')
                return redirect(url_for('login'))

        if bcrypt.checkpw(password_candidate.encode('utf-8'), stored_hash):
            if is_active == 0:
                flash('Account not activated.', 'warning')
                return redirect(url_for('login'))

            with sqlite3.connect(DB_NAME, timeout=10) as conn:
                c = conn.cursor()
                c.execute("UPDATE users SET failed_attempts = 0, lockout_until = NULL WHERE id = ?", (user_id,))
                conn.commit()

            if is_2fa_enabled == 1:
                session['pre_2fa_user_id'] = user_id
                return redirect(url_for('verify_2fa'))
            else:
                session['user_id'] = user_id
                log_attempt(username, user_ip, "SUCCESS")
                return redirect(url_for('profile'))
        else:
            failed_attempts += 1
            with sqlite3.connect(DB_NAME, timeout=10) as conn:
                if failed_attempts >= 3:
                    lockout_time = datetime.now() + timedelta(minutes=15)
                    conn.execute("UPDATE users SET failed_attempts = ?, lockout_until = ? WHERE id = ?", 
                                 (failed_attempts, lockout_time, user_id))
                    flash('Account locked for 15 min.', 'error')
                else:
                    conn.execute("UPDATE users SET failed_attempts = ? WHERE id = ?", (failed_attempts, user_id))
                    flash(f'Invalid password. Attempts left: {3 - failed_attempts}', 'error')
                conn.commit()
            
            log_attempt(username, user_ip, "FAILURE - Bad password")
            return redirect(url_for('login'))

    return render_template('login.html')

@app.route('/verify-2fa', methods=['GET', 'POST'])
def verify_2fa():
    if 'pre_2fa_user_id' not in session:
        return redirect(url_for('login'))

    if request.method == 'POST':
        code = request.form['code']
        user_id = session['pre_2fa_user_id']

        with sqlite3.connect(DB_NAME, timeout=10) as conn:
            c = conn.cursor()
            c.execute("SELECT username, totp_secret FROM users WHERE id = ?", (user_id,))
            user = c.fetchone()

        username = user[0]
        secret = user[1]

        totp = pyotp.TOTP(secret)
        if totp.verify(code):
            session.pop('pre_2fa_user_id', None)
            session['user_id'] = user_id
            log_attempt(username, request.remote_addr, "SUCCESS (2FA)")
            return redirect(url_for('profile'))
        else:
            flash('Invalid 2FA Code!', 'error')
            log_attempt(username, request.remote_addr, "FAILURE (2FA)")

    return render_template('verify_2fa.html')

@app.route('/profile', methods=['GET', 'POST'])
def profile():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    user_id = session['user_id']

    with sqlite3.connect(DB_NAME, timeout=10) as conn:
        c = conn.cursor()
        c.execute("SELECT username, totp_secret, is_2fa_enabled FROM users WHERE id = ?", (user_id,))
        user_data = c.fetchone()
    
    username, secret, is_enabled = user_data

    if not secret:
        secret = pyotp.random_base32()
        with sqlite3.connect(DB_NAME, timeout=10) as conn:
            conn.execute("UPDATE users SET totp_secret = ? WHERE id = ?", (secret, user_id))
            conn.commit()

    if request.method == 'POST':
        action = request.form.get('action')
        if action == 'enable':
            with sqlite3.connect(DB_NAME, timeout=10) as conn:
                conn.execute("UPDATE users SET is_2fa_enabled = 1 WHERE id = ?", (user_id,))
                conn.commit()
            is_enabled = 1
            flash('2FA Enabled!', 'success')
        elif action == 'disable':
            with sqlite3.connect(DB_NAME, timeout=10) as conn:
                conn.execute("UPDATE users SET is_2fa_enabled = 0 WHERE id = ?", (user_id,))
                conn.commit()
            is_enabled = 0
            flash('2FA Disabled.', 'info')

    totp_uri = pyotp.totp.TOTP(secret).provisioning_uri(name=username, issuer_name='FlaskLab')
    qr = qrcode.make(totp_uri)
    buffered = io.BytesIO()
    qr.save(buffered, format="PNG")
    qr_b64 = base64.b64encode(buffered.getvalue()).decode("utf-8")

    return render_template('profile.html', username=username, qr_code=qr_b64, is_2fa_enabled=is_enabled, secret=secret)

@app.route('/logs')
def view_logs():
    with sqlite3.connect(DB_NAME, timeout=10) as conn:
        c = conn.cursor()
        c.execute("SELECT * FROM login_logs ORDER BY attempt_time DESC")
        logs = c.fetchall()
    
    html = "<h2>Audit Logs</h2><table border='1'><tr><th>ID</th><th>User</th><th>IP</th><th>Time</th><th>Status</th></tr>"
    for row in logs:
        html += f"<tr><td>{row[0]}</td><td>{row[1]}</td><td>{row[2]}</td><td>{row[3]}</td><td>{row[4]}</td></tr>"
    html += "</table><br><a href='/profile'>Back</a>"
    return html

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))