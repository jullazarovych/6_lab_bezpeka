import sqlite3
import re
import bcrypt
import random
import string
import secrets
import io
from datetime import datetime, timedelta
from flask import render_template, request, redirect, url_for, flash, session, send_file
from flask_mail import Message
from captcha.image import ImageCaptcha
from app import app, mail

DB_NAME = 'users.db'

def init_db():
    with sqlite3.connect(DB_NAME) as conn:
        c = conn.cursor()
        c.execute('''CREATE TABLE IF NOT EXISTS users 
                     (id INTEGER PRIMARY KEY AUTOINCREMENT, 
                      username TEXT UNIQUE, 
                      password_hash BLOB,
                      is_active INTEGER DEFAULT 0,
                      activation_token TEXT,
                      failed_attempts INTEGER DEFAULT 0,
                      lockout_until TIMESTAMP)''')
        
        c.execute('''CREATE TABLE IF NOT EXISTS login_logs
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      username TEXT,
                      ip_address TEXT,
                      attempt_time TIMESTAMP,
                      status TEXT)''')
        conn.commit()

init_db()

def log_attempt(username, ip, status):
    with sqlite3.connect(DB_NAME) as conn:
        c = conn.cursor()
        c.execute("INSERT INTO login_logs (username, ip_address, attempt_time, status) VALUES (?, ?, ?, ?)",
                  (username, ip, datetime.now(), status))
        conn.commit()

def validate_password(password):
    if len(password) < 8:
        return False
    if not re.search(r"[a-z]", password):
        return False
    if not re.search(r"[A-Z]", password):
        return False
    if not re.search(r"\d", password):
        return False
    if not re.search(r"[ !@#$%^&*()_+\-=\[\]{};':\\|,.<>/?]", password):
        return False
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
            flash('Invalid CAPTCHA! Please try again.', 'error')
            return redirect(url_for('register'))

        if not validate_password(password):
            flash('Password is too weak! Requirements: 8+ chars, upper/lower case, digits, special symbols.', 'error')
            return redirect(url_for('register'))

        hashed_pw = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())
        activation_token = secrets.token_urlsafe(32)

        try:
            with sqlite3.connect(DB_NAME) as conn:
                c = conn.cursor()
                c.execute("""INSERT INTO users (username, password_hash, is_active, activation_token, failed_attempts) 
                             VALUES (?, ?, 0, ?, 0)""", (username, hashed_pw, activation_token))
                conn.commit()

            activate_url = url_for('activate_account', token=activation_token, _external=True)
            
            try:
                msg = Message("Account Activation", recipients=[username])
                msg.body = f"To activate your account, please click the following link: {activate_url}"
                mail.send(msg)
                flash(f'Activation email sent to {username}.', 'info')
            except Exception as e:
                print(f"\n{'='*40}")
                print(f"SMTP ERROR (Test Mode): {e}")
                print(f"ACTIVATION LINK: {activate_url}")
                print(f"{'='*40}\n")
                flash('Could not send email. Activation link printed to server console.', 'warning')

            session.pop('captcha_code', None)
            return redirect(url_for('login'))

        except sqlite3.IntegrityError:
            flash('User already exists.', 'error')
            return redirect(url_for('register'))

    return render_template('register.html')

@app.route('/activate/<token>')
def activate_account(token):
    with sqlite3.connect(DB_NAME) as conn:
        c = conn.cursor()
        c.execute("SELECT id FROM users WHERE activation_token = ?", (token,))
        user = c.fetchone()
        
        if user:
            c.execute("UPDATE users SET is_active = 1, activation_token = NULL WHERE id = ?", (user[0],))
            conn.commit()
            flash('Account successfully activated! You can now log in.', 'success')
        else:
            flash('Invalid or expired activation link.', 'error')
            
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password_candidate = request.form['password']
        user_ip = request.remote_addr

        with sqlite3.connect(DB_NAME) as conn:
            c = conn.cursor()
            c.execute("""SELECT id, password_hash, is_active, failed_attempts, lockout_until 
                         FROM users WHERE username = ?""", (username,))
            user_data = c.fetchone()

        if user_data is None:
            log_attempt(username, user_ip, "FAILURE - User not found")
            flash('User not found or invalid credentials.', 'error')
            return redirect(url_for('login'))

        user_id = user_data[0]
        stored_hash = user_data[1]
        is_active = user_data[2]
        failed_attempts = user_data[3]
        lockout_until = user_data[4]

        if lockout_until:
            lockout_time = datetime.strptime(lockout_until, '%Y-%m-%d %H:%M:%S.%f')
            if datetime.now() < lockout_time:
                wait_seconds = (lockout_time - datetime.now()).seconds
                log_attempt(username, user_ip, "BLOCKED - Attempt during lockout")
                flash(f'Account locked due to too many failed attempts. Try again in {wait_seconds // 60} minutes.', 'error')
                return redirect(url_for('login'))

        if bcrypt.checkpw(password_candidate.encode('utf-8'), stored_hash):
            if is_active == 0:
                log_attempt(username, user_ip, "FAILURE - Account inactive")
                flash('Account not activated! Check your email or console.', 'warning')
                return redirect(url_for('login'))

            with sqlite3.connect(DB_NAME) as conn:
                c = conn.cursor()
                c.execute("UPDATE users SET failed_attempts = 0, lockout_until = NULL WHERE id = ?", (user_id,))
                conn.commit()

            log_attempt(username, user_ip, "SUCCESS")
            return f"<h1>Welcome, {username}!</h1> <br> <a href='/logs'>View Login Logs (Admin)</a>"
        
        else:
            failed_attempts += 1
            log_msg = "FAILURE - Bad password"
            
            with sqlite3.connect(DB_NAME) as conn:
                c = conn.cursor()
                
                if failed_attempts >= 3:
                    lockout_time = datetime.now() + timedelta(minutes=15)
                    c.execute("UPDATE users SET failed_attempts = ?, lockout_until = ? WHERE id = ?", 
                              (failed_attempts, lockout_time, user_id))
                    log_msg = "LOCKED OUT - 3 failed attempts"
                    flash('Too many failed attempts! Account locked for 15 minutes.', 'error')
                else:
                    c.execute("UPDATE users SET failed_attempts = ? WHERE id = ?", (failed_attempts, user_id))
                    flash(f'Invalid password! Attempts remaining: {3 - failed_attempts}', 'error')
                
                conn.commit()
            
            log_attempt(username, user_ip, log_msg)
            return redirect(url_for('login'))

    return render_template('login.html')

@app.route('/logs')
def view_logs():
    with sqlite3.connect(DB_NAME) as conn:
        c = conn.cursor()
        c.execute("SELECT * FROM login_logs ORDER BY attempt_time DESC")
        logs = c.fetchall()
    
    html = "<h2>Login Audit Log</h2><table border='1'><tr><th>ID</th><th>User</th><th>IP</th><th>Time</th><th>Status</th></tr>"
    for row in logs:
        html += f"<tr><td>{row[0]}</td><td>{row[1]}</td><td>{row[2]}</td><td>{row[3]}</td><td>{row[4]}</td></tr>"
    html += "</table><br><a href='/login'>Back</a>"
    return html