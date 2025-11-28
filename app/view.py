import sqlite3
import re
import bcrypt
import random  
import string  
import io      
from captcha.image import ImageCaptcha
from flask import render_template, request, redirect, url_for, flash, session, send_file
from app import app

DB_NAME = 'users.db'

def init_db():
    with sqlite3.connect(DB_NAME) as conn:
        c = conn.cursor()
        c.execute('''CREATE TABLE IF NOT EXISTS users 
                     (id INTEGER PRIMARY KEY AUTOINCREMENT, 
                      username TEXT UNIQUE, 
                      password_hash BLOB)''')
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
            flash('Invalid CAPTCHA! Try again.', 'error')
            return redirect(url_for('register'))

        if not validate_password(password):
            flash('Password is too simple!', 'error')
            return redirect(url_for('register'))

        hashed_pw = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())

        try:
            with sqlite3.connect(DB_NAME) as conn:
                c = conn.cursor()
                c.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", (username, hashed_pw))
                conn.commit()
            
            session.pop('captcha_code', None)
            
            flash('Registration successful! Now log in.', 'success')
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash('Such user already exists.', 'error')
            return redirect(url_for('register'))

    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password_candidate = request.form['password']

        with sqlite3.connect(DB_NAME) as conn:
            c = conn.cursor()
            c.execute("SELECT password_hash FROM users WHERE username = ?", (username,))
            user_data = c.fetchone()

        if user_data is None:
            flash('User not found. Please register.', 'info')
            return redirect(url_for('register'))

        stored_hash = user_data[0]
        if bcrypt.checkpw(password_candidate.encode('utf-8'), stored_hash):
            return f"<h1>Congratulations, {username}! You have been successfully logged in.</h1>"
        else:
            flash('Incorrect password!', 'error')
            return redirect(url_for('login'))

    return render_template('login.html')