#!/bin/sh
set -eu
umask 077
[ -n "${ZAP_API_KEY:-}" ] || { echo "ZAP_API_KEY is required" >&2; exit 1; }
printf 'api.key=%s\n' "$ZAP_API_KEY" > /tmp/spider-zap.properties
/zap/zap.sh -silent -daemon -host 127.0.0.1 -port 8090 -configfile /tmp/spider-zap.properties -config api.addrs.addr.name=127.0.0.1 -config api.addrs.addr.regex=false -config autoupdate.checkOnStart=false -config autoupdate.downloadNewRelease=false -config connection.timeoutInSecs=10 &
zap_pid=$!
python3 - <<'PY'
import os
import time
import urllib.parse
import urllib.request
key = os.environ['ZAP_API_KEY']
base = 'http://127.0.0.1:8090/JSON/'
for attempt in range(60):
    try:
        query = urllib.parse.urlencode({'apikey': key, 'localAddress': '127.0.0.1',
                                        'remoteAddress': '127.0.0.1', 'port': '0'})
        with urllib.request.urlopen(base + 'oast/action/setCallbackOptions/?' + query, timeout=2) as response:
            if b'"Result":"OK"' in response.read():
                break
    except (OSError, ValueError):
        pass
    time.sleep(0.5)
else:
    raise SystemExit('ZAP callback configuration failed')
PY
wait "$zap_pid"
