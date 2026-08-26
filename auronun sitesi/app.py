import os
from flask import Flask, render_template, abort, request
from flask_talisman import Talisman
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)

app.secret_key = os.getenv('SECRET_KEY')

app.config.update(
    SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=True,  SESSION_COOKIE_SAMESITE='Lax', PERMANENT_SESSION_LIFETIME=1800
)

Talisman(
  app,
  force_https=False,
   content_security_policy={
'default-src': ["'self'"],

'style-src': [
  "'self'",
 "https://fonts.googleapis.com",
  "'unsafe-inline'"
   ],

  'font-src': [
   "https://fonts.gstatic.com"
  ],

'img-src': ["'self'", "data:"],

'object-src': ["'none'"],

'base-uri': ["'self'"],

'frame-ancestors': ["'none'"]
   }
)

Limiter(
app=app,
key_func=get_remote_address,
default_limits=["10 per minute"]
)


BLOCKED = [
    "sqlmap",
    "nikto",
  "nmap",
    "curl",
    "wget"
]

@app.before_request
def block_bad_requests():

    ua = request.headers.get('User-Agent', '').lower()

    for bad in BLOCKED:
        if bad in ua:
            abort(403)

@app.route('/')
def home():
  return render_template('index.html')

@app.errorhandler(404)
def not_found(e):
    return render_template('index.html'), 404

@app.errorhandler(403)
def forbidden(e):
    return "403", 403

if __name__ == '__main__':
 app.run

