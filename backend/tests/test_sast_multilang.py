import json
from types import SimpleNamespace

from app.sast.scanners import treesitter_scan
from app.scope import Scope


def test_sast_multifunction_nodejs_php_python(tmp_path):
    (tmp_path / "app.js").write_text(
        """
const express = require('express');
const { exec } = require('child_process');
const app = express();

function buildUserQuery(uid) {
    return "SELECT * FROM users WHERE id = " + uid;
}

function runDiagnostics(host) {
    return exec("ping -c 1 " + host);
}

function evalCustomRule(expr) {
    return eval(expr);
}

app.get('/api/users', (req, res) => {
    const q = buildUserQuery(req.query.id);
    res.send(q);
});
""".lstrip()
    )

    (tmp_path / "index.php").write_text(
        """<?php
function fetch_order($conn, $orderId) {
    $sql = "SELECT * FROM orders WHERE id = " . $orderId;
    return mysqli_query($conn, $sql);
}

function export_report($fmt) {
    return shell_exec("wkhtmltopdf " . $fmt);
}

function restore_state($blob) {
    return unserialize($blob);
}
?>
""".lstrip()
    )

    (tmp_path / "server.py").write_text(
        """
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
""".lstrip()
    )

    ctx = SimpleNamespace(scope=Scope(origins=["http://127.0.0.1:3000"]), proxy=None, config={})
    out = json.loads(treesitter_scan([str(tmp_path)], 30, ctx))
    assert set(out["languages"].keys()) == {"javascript", "php", "python"}
    cwes = {f["cwe"] for f in out["findings"]}
    assert "CWE-89" in cwes   # SQLi across multi-function helpers
    assert "CWE-78" in cwes   # Command injection (exec / shell_exec / os.system)
    assert "CWE-95" in cwes or "CWE-502" in cwes  # eval / unserialize / pickle
    route_paths = {r["path"] for r in out["routes"]}
    assert "/api/users" in route_paths
    assert "/api/profile" in route_paths
