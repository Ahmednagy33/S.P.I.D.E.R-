// Sample vulnerable Node.js/Express fixture for SAST & route correlation verification
const express = require("express");
const child_process = require("child_process");
const app = express();

app.post("/api/ping", (req, res) => {
  // Intentional CWE-78 command execution sink
  const out = child_process.execSync("ping -c 1 " + req.body.host);
  res.send(out.toString());
});
