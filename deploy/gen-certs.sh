#!/usr/bin/env bash
# A private CA and the ePDG's IKEv2 certificate, made once (an existing certificate is kept).
#   gen-certs.sh <dir> <ePDG FQDN>
# Phones authenticate with EAP-AKA and do not check this certificate, but the ePDG will not start without one,
# and TS 33.402 8.2.4.3 needs keyUsage digitalSignature on it. To use your own, put ca.crt, epdg.crt and
# epdg.key in <dir> before install.sh runs.
set -euo pipefail
D=${1:?usage: gen-certs.sh <dir> <ePDG FQDN>}
FQDN=${2:?usage: gen-certs.sh <dir> <ePDG FQDN>}
mkdir -p "$D"
cd "$D"
if [ -s epdg.crt ] && [ -s epdg.key ]; then echo "certificates present in $D"; exit 0; fi
umask 077
openssl genrsa -out ca.key 2048 2>/dev/null
openssl req -x509 -new -nodes -key ca.key -sha256 -days 3650 -subj "/CN=EasyCore ePDG CA" -out ca.crt
openssl genrsa -out epdg.key 2048 2>/dev/null
openssl req -new -key epdg.key -subj "/CN=$FQDN" -out epdg.csr
printf "subjectAltName=DNS:%s\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n" "$FQDN" >san.ext
openssl x509 -req -in epdg.csr -CA ca.crt -CAkey ca.key -CAcreateserial -sha256 -days 825 -extfile san.ext -out epdg.crt 2>/dev/null
chmod 644 ca.crt epdg.crt
rm -f epdg.csr san.ext ca.srl
echo "certificates made in $D ($FQDN)"
