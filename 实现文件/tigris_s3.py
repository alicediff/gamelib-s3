#!/usr/bin/env python3
"""Tigris S3 helper — zero-dependency SigV4 client (stdlib only).

Credentials live in ../credentials.env (chmod 600, persistent home area):
  AWS_ACCESS_KEY_ID=...
  AWS_SECRET_ACCESS_KEY=...
  AWS_ENDPOINT_URL_S3=https://t3.storage.dev   (optional, this is the default)
  AWS_REGION=auto                              (optional, this is the default)

Usage:
  tigris_s3.py list-buckets
  tigris_s3.py create-bucket <bucket>
  tigris_s3.py delete-bucket <bucket>
  tigris_s3.py list <bucket> [prefix]
  tigris_s3.py put <bucket> <key> <local-file>
  tigris_s3.py get <bucket> <key> <local-file>
  tigris_s3.py delete <bucket> <key>
  tigris_s3.py roundtrip        # self-test in a throwaway muse-test-* bucket

Signing notes (learned 2026-11-28):
  - Canonical header names MUST be lowercased before sorting, otherwise
    PutObject with extra headers returns SignatureDoesNotMatch.
  - Path-style addressing (endpoint/bucket/key) is used; Tigris accepts it.
"""
import hashlib
import hmac
import os
import sys
import urllib.request
import urllib.error
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
CRED_PATH = os.path.join(HERE, "..", "credentials.env")
SERVICE = "s3"


def load_creds():
    creds = {}
    if os.path.exists(CRED_PATH):
        with open(CRED_PATH, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                creds[k.strip()] = v.strip()
    # environment overrides file (handy for one-off transient use)
    for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY",
              "AWS_ENDPOINT_URL_S3", "AWS_REGION"):
        if os.environ.get(k):
            creds[k] = os.environ[k]
    ak = creds.get("AWS_ACCESS_KEY_ID")
    sk = creds.get("AWS_SECRET_ACCESS_KEY")
    if not ak or not sk:
        sys.exit("missing credentials: AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY "
                 "not found in credentials.env or environment")
    endpoint = creds.get("AWS_ENDPOINT_URL_S3", "https://t3.storage.dev").rstrip("/")
    region = creds.get("AWS_REGION", "auto")
    return ak, sk, endpoint, region


def sign(key, msg):
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def signing_key(secret, datestamp, region):
    k = sign(("AWS4" + secret).encode("utf-8"), datestamp)
    k = sign(k, region)
    k = sign(k, SERVICE)
    k = sign(k, "aws4_request")
    return k


def request(method, ak, sk, endpoint, region, path="/", query="",
            body=b"", extra_headers=None):
    host = endpoint.split("://", 1)[1]
    now = datetime.now(timezone.utc)
    amzdate = now.strftime("%Y%m%dT%H%M%SZ")
    datestamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(body).hexdigest()

    headers = {
        "host": host,
        "x-amz-date": amzdate,
        "x-amz-content-sha256": payload_hash,
    }
    if extra_headers:
        for k, v in extra_headers.items():
            headers[k.lower()] = v

    # canonical headers: lowercase names, sorted (the 2026-11-28 gotcha)
    names = sorted(headers.keys())
    canon_headers = "".join(f"{n}:{headers[n].strip()}\n" for n in names)
    signed_headers = ";".join(names)

    canon_request = "\n".join([
        method, path, query, canon_headers, signed_headers, payload_hash,
    ])
    scope = f"{datestamp}/{region}/{SERVICE}/aws4_request"
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256", amzdate, scope,
        hashlib.sha256(canon_request.encode("utf-8")).hexdigest(),
    ])
    signature = hmac.new(signing_key(sk, datestamp, region),
                         string_to_sign.encode("utf-8"),
                         hashlib.sha256).hexdigest()
    headers["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )

    url = endpoint + path + (("?" + query) if query else "")
    req = urllib.request.Request(url, data=(body if method in ("PUT", "POST") else None),
                                 method=method)
    for k, v in headers.items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def find_texts(root, parent_name, child_name):
    """Collect child element texts regardless of XML namespace
    (Tigris returns S3 XML without a namespace prefix)."""
    out = []
    for parent in root.iter():
        if parent.tag.split("}")[-1] != parent_name:
            continue
        for child in parent:
            if child.tag.split("}")[-1] == child_name:
                out.append(child.text)
    return out


def show(status, data, binary_ok=False):
    print(f"HTTP {status}")
    if data:
        if binary_ok:
            print(f"({len(data)} bytes)")
        else:
            print(data.decode("utf-8", errors="replace"))


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    ak, sk, endpoint, region = load_creds()
    cmd = argv[1]

    if cmd == "list-buckets":
        s, d = request("GET", ak, sk, endpoint, region, "/")
        show(s, d)
        if s == 200:
            root = ET.fromstring(d)
            print("buckets:", find_texts(root, "Bucket", "Name"))
        return 0 if s == 200 else 1

    if cmd == "create-bucket":
        s, d = request("PUT", ak, sk, endpoint, region, "/" + argv[2])
        show(s, d)
        return 0 if s in (200, 409) else 1

    if cmd == "delete-bucket":
        s, d = request("DELETE", ak, sk, endpoint, region, "/" + argv[2])
        show(s, d)
        return 0 if s in (200, 204) else 1

    if cmd == "list":
        prefix = argv[3] if len(argv) > 3 else ""
        q = ("list-type=2&prefix=" + urllib.request.quote(prefix, safe="")) if prefix else "list-type=2"
        s, d = request("GET", ak, sk, endpoint, region, "/" + argv[2], query=q)
        show(s, d)
        if s == 200:
            root = ET.fromstring(d)
            keys = find_texts(root, "Contents", "Key")
            print(f"objects ({len(keys)}):", keys)
        return 0 if s == 200 else 1

    if cmd == "put":
        bucket, key, local = argv[2], argv[3], argv[4]
        with open(local, "rb") as f:
            body = f.read()
        import mimetypes
        ctype = mimetypes.guess_type(local)[0] or "application/octet-stream"
        if ctype.startswith("text/"):
            ctype += "; charset=utf-8"
        s, d = request("PUT", ak, sk, endpoint, region,
                       f"/{bucket}/" + urllib.request.quote(key, safe="/"),
                       body=body, extra_headers={"Content-Type": ctype})
        show(s, d)
        return 0 if s == 200 else 1

    if cmd == "get":
        bucket, key, local = argv[2], argv[3], argv[4]
        s, d = request("GET", ak, sk, endpoint, region,
                       f"/{bucket}/" + urllib.request.quote(key, safe="/"))
        print(f"HTTP {s}")
        if s == 200:
            with open(local, "wb") as f:
                f.write(d)
            print(f"wrote {len(d)} bytes to {local}")
        else:
            show(s, d)
        return 0 if s == 200 else 1

    if cmd == "delete":
        s, d = request("DELETE", ak, sk, endpoint, region,
                       f"/{argv[2]}/" + urllib.request.quote(argv[3], safe="/"))
        show(s, d)
        return 0 if s in (200, 204) else 1

    if cmd == "roundtrip":
        import random, string
        suffix = "".join(random.choices(string.ascii_lowercase + string.digits, k=8))
        bucket = f"muse-test-{suffix}"
        payload = ("muse tigris roundtrip " + suffix).encode()
        ok = True
        s, d = request("PUT", ak, sk, endpoint, region, "/" + bucket)
        print(f"create-bucket {bucket}: HTTP {s}")
        ok &= s in (200, 409)
        s, d = request("PUT", ak, sk, endpoint, region, f"/{bucket}/hello.txt", body=payload)
        print(f"put: HTTP {s}")
        ok &= s == 200
        s, d = request("GET", ak, sk, endpoint, region, f"/{bucket}/hello.txt")
        print(f"get: HTTP {s}, byte-identical: {d == payload}")
        ok &= (s == 200 and d == payload)
        s, d = request("GET", ak, sk, endpoint, region, "/" + bucket, query="list-type=2")
        print(f"list: HTTP {s}, contains hello.txt: {b'hello.txt' in d}")
        ok &= s == 200 and b"hello.txt" in d
        s, d = request("DELETE", ak, sk, endpoint, region, f"/{bucket}/hello.txt")
        print(f"delete object: HTTP {s}")
        ok &= s in (200, 204)
        s, d = request("DELETE", ak, sk, endpoint, region, "/" + bucket)
        print(f"delete bucket: HTTP {s}")
        ok &= s in (200, 204)
        print("ROUNDTRIP", "OK" if ok else "FAILED")
        return 0 if ok else 1

    print(f"unknown command: {cmd}")
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
