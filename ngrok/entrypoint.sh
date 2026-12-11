#!/bin/sh
set -eu

: "${NGROK_AUTHTOKEN:?NGROK_AUTHTOKEN is required}"
: "${NGROK_TARGET:=honeypot:8080}"
: "${NGROK_WEB_ADDR:=127.0.0.1:4040}"
umask 077

printf 'version: 3\nagent:\n  web_addr: %s\n' "$NGROK_WEB_ADDR" > /var/lib/ngrok/ngrok.yml
printf 'version: 3\nagent:\n  authtoken: %s\n' "$NGROK_AUTHTOKEN" > /var/lib/ngrok/auth-config.yml

exec ngrok \
  --config=/var/lib/ngrok/ngrok.yml \
  --config=/var/lib/ngrok/auth-config.yml \
  http "$NGROK_TARGET" \
  --log=stdout
