#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
cd "$work"
openssl req -new -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=ImportedIdentityFixture -keyout key.pem -out cert.pem >/dev/null 2>&1
openssl req -new -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=UnrelatedFixture -keyout other-key.pem -out other.pem >/dev/null 2>&1
openssl x509 -in other.pem -outform DER -out other.der
openssl pkcs12 -export -inkey key.pem -in cert.pem -passout pass:test-password -out encrypted.p12
openssl pkcs12 -export -inkey key.pem -in cert.pem -passout pass: -out empty.p12
printf 'synthetic provisioning profile payload' > payload.txt
openssl cms -sign -binary -nodetach -in payload.txt -signer cert.pem -inkey key.pem -outform DER -out profile.cms
${CXX:-c++} -std=c++11 -Wall -Wextra -Werror "$root/Tests/Signing/imported_identity_fixture.cpp" $(pkg-config --cflags --libs openssl) -o fixture
./fixture encrypted.p12 other.der empty.p12 profile.cms payload.txt
