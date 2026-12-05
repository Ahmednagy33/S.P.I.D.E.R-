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
