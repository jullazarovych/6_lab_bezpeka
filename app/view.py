import sqlite3
import re
import bcrypt
import random
import string
import secrets
import io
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
                      activation_token TEXT)''')
        conn.commit()

init_db()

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
                c.execute("""INSERT INTO users (username, password_hash, is_active, activation_token) 
                             VALUES (?, ?, 0, ?)""", (username, hashed_pw, activation_token))
                conn.commit()

            activate_url = url_for('activate_account', token=activation_token, _external=True)
            
            try:
                msg = Message("Account Activation", recipients=[username])
                msg.body = f"To activate your account, please click the following link: {activate_url}"
                mail.send(msg)
                flash(f'Activation email sent to {username}. Please check your inbox.', 'info')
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

        with sqlite3.connect(DB_NAME) as conn:
            c = conn.cursor()
            c.execute("SELECT password_hash, is_active FROM users WHERE username = ?", (username,))
            user_data = c.fetchone()

        if user_data is None:
            flash('User not found. Please register.', 'info')
            return redirect(url_for('register'))

        stored_hash = user_data[0]
        is_active = user_data[1]

        if bcrypt.checkpw(password_candidate.encode('utf-8'), stored_hash):
            if is_active == 0:
                flash('Account not activated! Check your email or console.', 'warning')
                return redirect(url_for('login'))
            
            return f"<h1>Welcome, {username}! You have successfully logged in.</h1>"
        else:
            flash('Invalid password!', 'error')
            return redirect(url_for('login'))

    return render_template('login.html')