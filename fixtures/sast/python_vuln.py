"""Sample vulnerable Python fixture for SAST & Combined correlation verification."""
from flask import Flask, request

app = Flask(__name__)


@app.get("/api/users")
def lookup_user():
    uid = request.args.get("id", "1")
    # Intentional CWE-89 SQL string concatenation fixture
    query = "SELECT id, email FROM users WHERE id = " + uid
    return query


@app.post("/api/eval")
def evaluate_expr():
    # Intentional CWE-95 dynamic code evaluation fixture
    return str(eval(request.data.decode("utf-8")))
