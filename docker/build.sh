#!/usr/bin/env sh
# Build/pull hardened non-root sandbox images for SPIDER.
# Pass --core-only to build only nmap + katana quickly.
set -e
DIR="$(dirname "$0")"

docker build -t spider/nmap:1 "$DIR/nmap"
docker pull projectdiscovery/katana@sha256:5ef26e3fe506130acd818f098e63c4b295b399af501df29a9509d5c872b5e456
docker tag projectdiscovery/katana@sha256:5ef26e3fe506130acd818f098e63c4b295b399af501df29a9509d5c872b5e456 spider/katana:1

if [ "${1:-}" = "--core-only" ]; then
  exit 0
fi

docker build -t spider/bandit:1 "$DIR/bandit"
docker build -t spider/semgrep:1 "$DIR/semgrep"
docker build -t spider/sqlmap:1 "$DIR/sqlmap"

docker pull projectdiscovery/nuclei:v3.3.6 && docker tag projectdiscovery/nuclei:v3.3.6 spider/nuclei:1
docker pull zricethezav/gitleaks:v8.21.2 && docker tag zricethezav/gitleaks:v8.21.2 spider/gitleaks:1
docker pull aquasec/trivy:0.57.1 && docker tag aquasec/trivy:0.57.1 spider/trivy:1
