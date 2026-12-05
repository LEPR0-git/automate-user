#!/bin/bash
mkdir -p nginx/certs
openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout nginx/certs/selfsigned.key \
  -out nginx/certs/selfsigned.crt \
  -subj "/C=CM/ST=Centre/L=Yaounde/O=Lab/OU=IT/CN=localhost"
chmod 600 nginx/certs/selfsigned.key
echo "[+] Certificat TLS autosigné généré avec succès dans nginx/certs/"
