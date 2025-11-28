from flask import Flask

app = Flask(__name__)
app.secret_key = "secRet_ke^"

from app import view