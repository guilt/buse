# NBD TLS test certificates

- `ca.pem` — self-signed RSA-2048 test root CA (`CA:TRUE`, `keyCertSign`).
- `server.pem` / `server.key` — leaf RSA-2048 server certificate for
  `localhost` and `127.0.0.1`, signed by `ca.pem` (`serverAuth`), generated
  for the `tls` feature tests only.

Regenerate with OpenSSL (keep `ca.key` outside the repository):

```sh
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem \
  -days 3650 -subj "/CN=buse test CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  -addext "authorityKeyIdentifier=keyid:always,issuer"
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr \
  -subj "/CN=localhost"
printf '%s\n' \
  'basicConstraints=critical,CA:FALSE' \
  'keyUsage=critical,digitalSignature,keyEncipherment' \
  'extendedKeyUsage=serverAuth' \
  'subjectAltName=DNS:localhost,IP:127.0.0.1' \
  'subjectKeyIdentifier=hash' \
  'authorityKeyIdentifier=keyid,issuer' > ext.cnf
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -out server.pem -days 3650 -extfile ext.cnf
```

Do not use these keys outside tests.
