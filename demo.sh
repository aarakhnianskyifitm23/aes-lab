#!/usr/bin/env bash
# Демонстраційний сценарій (відтворює outputs/demo_session.txt). Пароль лише для демо!
cd "$(dirname "$0")"
export AESLAB_PASSWORD='Andrii-Lab45-2026'
python3 aes_cli.py -c "key new demo" -c "key list" -c "key use demo" -c "status" \
 -c "encrypt data/sample.txt outputs/sample.gcm.enc" -c "info outputs/sample.gcm.enc" -c "decrypt outputs/sample.gcm.enc outputs/sample.gcm.dec" \
 -c "mode cbc" -c "set padding ansix923" -c "status" \
 -c "encrypt data/sample.txt outputs/sample.cbc.enc" -c "info outputs/sample.cbc.enc" -c "decrypt outputs/sample.cbc.enc outputs/sample.cbc.dec" \
 -c "mode ctr" -c "encrypt data/sample.txt outputs/sample.ctr.enc" -c "decrypt outputs/sample.ctr.enc outputs/sample.ctr.dec" \
 -c "mode gcm" -c "set keybits 128" -c "set ivlen 8" \
 -c "tamper outputs/sample.gcm.enc outputs/sample.gcm.tampered" -c "decrypt outputs/sample.gcm.tampered outputs/x.dec" \
 -c "tamper outputs/sample.cbc.enc outputs/sample.cbc.tampered" -c "decrypt outputs/sample.cbc.tampered outputs/y.dec"
echo; echo "--- 3 спроби з неправильним паролем ---"
for i in 1 2 3; do AESLAB_PASSWORD='Wrong-Passw0rd-9' python3 aes_cli.py -c "key use demo"; done
KID=$(python3 -c "import json;print(json.load(open('keystore.json'))['keys'][0]['key_id'])")
echo; python3 aes_cli.py -c "key list" -c "logs summary" -c "key revoke --id $KID" -c "key list" -c "key use demo" \
 -c "encrypt data/sample.txt outputs/after_revoke.enc" -c "decrypt outputs/sample.gcm.enc outputs/sample.gcm.dec2"
echo; python3 aes_cli.py -c "logs tail 6"
