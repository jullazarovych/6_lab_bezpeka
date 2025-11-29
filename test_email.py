import os
from dotenv import load_dotenv
import smtplib
from email.message import EmailMessage

load_dotenv()

EMAIL_USER = os.getenv('MAIL_USERNAME')
EMAIL_PASS = os.getenv('MAIL_PASSWORD')

print(f"Спроба входу як: {EMAIL_USER}")

msg = EmailMessage()
msg.set_content("Це тестовий лист з Python!")
msg['Subject'] = "Test Email"
msg['From'] = EMAIL_USER
msg['To'] = EMAIL_USER  

try:
    server = smtplib.SMTP('smtp.gmail.com', 587)
    server.starttls()
    server.login(EMAIL_USER, EMAIL_PASS)
    server.send_message(msg)
    server.quit()
    print("success")
except Exception as e:
    print(f"error: {e}")