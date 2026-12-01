#!/bin/sh
# Regenerates the date-invalid TLS fixtures used by zig/net/tls_dates_test.zig and the
# `tls_dates` integration scenario.
#
# These have their own CA on purpose. The original `test_ca.pem` was created once by hand
# and its key was thrown away, so its leaves cannot be re-signed; keeping this family
# separate means regenerating it never invalidates the existing fixtures. Everything here
# is throwaway test material for loopback only — never a key that has protected anything
# real.
#
# What the fixtures are for: Mbed TLS only checks certificate validity periods when the
# build defines MBEDTLS_HAVE_TIME_DATE (library/x509_crt.c guards the expired and
# not-yet-valid flags with it). Without that define an expired chain verifies cleanly, so
# the config flag needs a certificate that is actually out of date to prove it is on.
#
# Requires OpenSSL 3.2 or newer for `req -not_before` / `-not_after`. Tested with 3.6.5.
# Run from this directory; it overwrites the files named below.
set -eu

CN_HOST=localhost
DAYS_CA=36500

gen() { # name not_before not_after
    name=$1; nb=$2; na=$3
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$name.key" 2>/dev/null
    openssl req -new -key "$name.key" -subj "/CN=$CN_HOST" -out "$name.csr"
    openssl x509 -req -in "$name.csr" -CA test_dates_ca.pem -CAkey test_dates_ca.key \
        -CAcreateserial -set_serial "0x$(date +%s)" \
        -not_before "$nb" -not_after "$na" \
        -extfile <(printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\n') \
        -out "$name.pem" 2>/dev/null
    rm -f "$name.csr"
}

# The CA's own window is deliberately wider than any leaf's, so a leaf can be expired or
# not-yet-valid while its issuer is currently valid: that isolates the check being tested
# from a second failure that would mask it.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out test_dates_ca.key 2>/dev/null
openssl req -new -x509 -key test_dates_ca.key -subj "/CN=DatesTestCA" \
    -not_before 20200101000000Z -days "$DAYS_CA" -out test_dates_ca.pem

# Long past. Stays expired forever, which is what makes it a stable fixture.
gen test_expired_cert 20200101000000Z 20200630235959Z
# Far future. Stays not-yet-valid until 2099.
gen test_future_cert 20990101000000Z 20991231235959Z
# Same window as the CA: the control case, where only the dates differ from the two above.
gen test_valid_cert 20200101000000Z 20991231235959Z

rm -f test_dates_ca.srl

for f in test_expired_cert test_future_cert test_valid_cert; do
    printf '%s  ' "$f"
    openssl x509 -in "$f.pem" -noout -dates | tr '\n' ' '
    openssl x509 -in "$f.pem" -noout -issuer -subject | tr '\n' ' '
    echo
done
