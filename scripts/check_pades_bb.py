#!/usr/bin/env python3
"""Structural PAdES B-B check for a signed PDF.

This is not a full validator. It checks the pieces the acceptance review asked
for: PDF 1.7 + ESIC extension declaration, the PAdES subfilter, the PDF
signature date (/M), and the CMS signingTime attribute.
"""

import re
import subprocess
import sys
import tempfile

pdf_path = sys.argv[1]
data = open(pdf_path, "rb").read()
checks = []


def check(name, condition, detail=""):
    checks.append((name, bool(condition), detail))


check("PDF header is 1.7", data.startswith(b"%PDF-1.7"), data[:9].decode("latin1"))
check("PAdES subfilter", b"/SubFilter /ETSI.CAdES.detached" in data)
check("PDF extension dictionary", b"/Extensions" in data)
check("ESIC extension", b"/ESIC" in data)
check("ESIC base version 1.7", b"/BaseVersion /1.7" in data)
check("ESIC extension level 1", b"/ExtensionLevel 1" in data)
check("signature date /M", re.search(rb"/M \(D:\d{14}", data) is not None)

contents = re.search(rb"/Contents\s*<([0-9A-Fa-f]+)>", data)
check("signature contents", contents is not None)
if contents:
    der = bytes.fromhex(contents.group(1).decode())
    with tempfile.NamedTemporaryFile(suffix=".der", delete=False) as handle:
        handle.write(der)
        der_path = handle.name
    printed = subprocess.run(
        ["openssl", "cms", "-cmsout", "-inform", "DER", "-in", der_path, "-print"],
        capture_output=True,
        text=True,
    )
    check("CMS signingTime", "signingTime" in printed.stdout, printed.stderr[:120])
    check("CMS messageDigest", "messageDigest" in printed.stdout)
    check("CMS signingCertificateV2", "signingCertificateV2" in printed.stdout)

failed = 0
for name, ok, detail in checks:
    print(("[PASS] " if ok else "[FAIL] ") + name + ((": " + detail) if detail and not ok else ""))
    if not ok:
        failed += 1

if failed:
    sys.exit(1)
