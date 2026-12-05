import os
import pickle
from flask import Flask, request

app = Flask(__name__)

def lookup_user(cursor, name):
    return cursor.execute("SELECT * FROM accounts WHERE name = '" + name + "'")

def check_host(ip):
    return os.system("ping -c 1 " + ip)

def load_session(raw):
    return pickle.loads(raw)

@app.route('/api/profile')
def profile():
    return lookup_user(None, request.args.get('name', ''))
