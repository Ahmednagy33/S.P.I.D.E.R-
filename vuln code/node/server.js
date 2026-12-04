const http = require('node:http');
const records = {'1': {owner:'alice', note:'Alice private fixture'}, '2': {owner:'bob', note:'Bob private fixture'}};
http.createServer((req,res) => {
 const u = new URL(req.url,'http://localhost');
 res.setHeader('Content-Type','text/html; charset=utf-8');
 if(u.pathname === '/echo') return res.end('<html><body>'+ (u.searchParams.get('text') || '') +'</body></html>');
 if(u.pathname === '/safe') return res.end((u.searchParams.get('text') || '').replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';'));
 if(u.pathname === '/api/note') {res.setHeader('Content-Type','application/json');return res.end(JSON.stringify(records[u.searchParams.get('id')] || {}));}
 res.setHeader('Set-Cookie','session=lab-only; Path=/');
 res.end('<a href="/echo?text=hello">Echo</a> <a href="/safe?text=hello">Safe echo</a> <a href="/api/note?id=1">Note</a>');
}).listen(8000,'0.0.0.0');
