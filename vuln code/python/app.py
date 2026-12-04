from flask import Flask, request, jsonify
import sqlite3
app = Flask(__name__)
db = sqlite3.connect(':memory:', check_same_thread=False)
db.executescript("CREATE TABLE products(id INTEGER, name TEXT); INSERT INTO products VALUES(1,'Apple'),(2,'Orange');")
@app.get('/')
def index():
    return '<a href="/search?q=Apple">Search</a> <a href="/safe?q=Apple">Safe search</a> <a href="/echo?text=hello">Echo</a>'
@app.get('/search')
def search():
    try:
        return jsonify(db.execute("SELECT * FROM products WHERE name = '" + request.args.get('q','') + "'").fetchall())
    except sqlite3.Error as exc:
        return 'sqlite3.OperationalError: ' + str(exc), 500
@app.get('/safe')
def safe():
    return jsonify(db.execute('SELECT * FROM products WHERE name = ?', (request.args.get('q',''),)).fetchall())
@app.get('/echo')
def echo():
    return '<html><body>' + request.args.get('text','') + '</body></html>'
app.run(host='0.0.0.0', port=8000, debug=False)
