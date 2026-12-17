#!/bin/bash
# Regenerates the test PKI in test/org/apache/tomcat/util/net (same DNs/SANs, aliases
# ca/tomcat/user1, storepass changeit, copy1 keypass tomcatpass). The committed localhost
# and user1 certificates/keystores expired in 2023, which makes the TLS tests fail. Test-only
# files: nothing here enters tomcat-embed-core.jar, and the workflow runs this on the CI
# checkout only. -storetype JKS: JDK 8's TrustManagerFactory does not treat a trustedCertEntry
# in a PKCS12 store as a trust anchor. PBE-SHA1-3DES/sha1 MAC on the intermediate p12: the
# runner's OpenSSL 3 defaults to PBES2/AES, which the JDK 8u282 keytool cannot read.
set -euo pipefail
cd "$(dirname "$0")/../../test/org/apache/tomcat/util/net"
DN='/C=US/ST=MA/L=Wakefield/O=The Apache Software Foundation/OU=Apache Tomcat PMC'
SP=changeit; KP=tomcatpass; DAYS=7300; SAN='subjectAltName=DNS:localhost,IP:127.0.0.1'
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
openssl req -x509 -newkey rsa:4096 -sha256 -days $DAYS -nodes \
    -keyout "$tmp/ca-key.pem" -out ca-cert.pem -subj "$DN/CN=Apache Tomcat Test CA"
rm -f ca.jks
keytool -importcert -noprompt -storetype JKS -alias ca -file ca-cert.pem -keystore ca.jks -storepass $SP
leaf() { local name=$1 alg=$2 cn=$3 ext=${4:-}
    # Same key encodings as the committed files: SEC1 EC key with EC PARAMETERS, PKCS#8 RSA key.
    if [ "$alg" = ec ]; then openssl ecparam -name prime256v1 -genkey -out ${name}-key.pem
    else openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out ${name}-key.pem; fi
    local extf="$tmp/$name.ext"; printf 'basicConstraints=CA:FALSE\n' > "$extf"; [ -n "$ext" ] && printf '%s\n' "$ext" >> "$extf"
    openssl req -new -key ${name}-key.pem -sha256 -subj "$DN/CN=$cn" -out "$tmp/$name.csr"
    openssl x509 -req -in "$tmp/$name.csr" -CA ca-cert.pem -CAkey "$tmp/ca-key.pem" \
        -CAcreateserial -sha256 -days $DAYS -extfile "$extf" -out ${name}-cert.pem; }
jks() { local name=$1 alias=$2 jks=$3 keypass=$4
    cat ${name}-cert.pem ca-cert.pem > "$tmp/$name-chain.pem"
    openssl pkcs12 -export -in "$tmp/$name-chain.pem" -inkey ${name}-key.pem -name $alias \
        -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1 \
        -passout pass:$SP -out "$tmp/$name.p12"
    rm -f "$jks"
    keytool -importkeystore -noprompt -srckeystore "$tmp/$name.p12" -srcstoretype PKCS12 -srcstorepass $SP -srcalias $alias \
        -destkeystore "$jks" -deststoretype JKS -deststorepass $SP -destkeypass $keypass -destalias $alias; }
leaf localhost-rsa rsa localhost "$SAN"
leaf localhost-ec  ec  localhost "$SAN"
leaf user1         rsa user1     ""
jks localhost-rsa tomcat localhost-rsa.jks       $SP
jks localhost-ec  tomcat localhost-ec.jks        $SP
jks user1         user1  user1.jks               $SP
jks localhost-rsa tomcat localhost-rsa-copy1.jks $KP
# TestCrlSupport: user2 (user2-crl.jks) is revoked in populated-crl.pem; empty-crl.pem revokes nothing.
leaf user2         rsa user2     ""
jks user2         user2  user2-crl.jks           $SP
: > "$tmp/index.txt"
echo 1000 > "$tmp/crlnumber"
printf '[ca]\ndefault_ca=crl_ca\n[crl_ca]\ndatabase=%s\ncrlnumber=%s\ndefault_md=sha256\ndefault_crl_days=%s\n' \
    "$tmp/index.txt" "$tmp/crlnumber" "$DAYS" > "$tmp/crl.cnf"
crl() { openssl ca -config "$tmp/crl.cnf" -cert ca-cert.pem -keyfile "$tmp/ca-key.pem" "$@"; }
crl -gencrl -out empty-crl.pem
crl -revoke user2-cert.pem
crl -gencrl -out populated-crl.pem
openssl verify -crl_check -CAfile ca-cert.pem -CRLfile empty-crl.pem user2-cert.pem
if openssl verify -crl_check -CAfile ca-cert.pem -CRLfile populated-crl.pem user2-cert.pem; then
    echo "populated-crl.pem does not revoke user2"; exit 1
fi
rm -f ca-cert.srl user1-cert.pem user1-key.pem user2-cert.pem user2-key.pem
echo "makeTestCerts: regenerated test PKI (valid $DAYS days)"
