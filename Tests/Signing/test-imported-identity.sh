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
# Reproduce the upstream builder: two plaintext data safes, no MAC or attributes.
openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out key.der
openssl x509 -in cert.pem -outform DER -out cert.der
python3 - <<'PY'
from pathlib import Path
def tlv(tag, b):
 n=len(b); length=bytes([n]) if n<128 else n.to_bytes((n.bit_length()+7)//8,'big'); length=length if n<128 else bytes([128+len(length)])+length
 return bytes([tag])+length+b
def seq(b): return tlv(0x30,b)
def ctx(b): return tlv(0xa0,b)
def octet(b): return tlv(4,b)
def oid(hexstr): return tlv(6,bytes.fromhex(hexstr))
def safe(b): return seq(oid('2a864886f70d010701')+ctx(octet(seq(b))))
def pfx(cert):
 key=seq(oid('2a864886f70d010c0a0101')+ctx(Path('key.der').read_bytes()))
 cb=seq(oid('2a864886f70d010c0a0103')+ctx(seq(oid('2a864886f70d01091601')+ctx(octet(cert)))))
 return seq(bytes.fromhex('020103')+seq(oid('2a864886f70d010701')+ctx(octet(seq(safe(key)+safe(cb))))))
Path('unprotected.p12').write_bytes(pfx(Path('cert.der').read_bytes()))
Path('mismatched.p12').write_bytes(pfx(Path('other.der').read_bytes()))
PY
printf 'synthetic provisioning profile payload' > payload.txt
openssl cms -sign -binary -nodetach -in payload.txt -signer cert.pem -inkey key.pem -outform DER -out profile.cms
${CXX:-c++} -std=c++11 -Wall -Wextra -Werror "$root/Tests/Signing/imported_identity_fixture.cpp" $(pkg-config --cflags --libs openssl) -o fixture
./fixture encrypted.p12 other.der empty.p12 profile.cms payload.txt unprotected.p12 mismatched.p12
