#!/bin/sh
set -eu
umask 077
printf 'api.key=%s\n' "$ZAP_API_KEY" > /tmp/spider-zap.properties
exec /zap/zap.sh -daemon -host 127.0.0.1 -port 8090 -configfile /tmp/spider-zap.properties -config api.addrs.addr.name=127.0.0.1 -config api.addrs.addr.regex=false -config autoupdate.checkOnStart=false -config autoupdate.downloadNewRelease=false -config connection.timeoutInSecs=10
