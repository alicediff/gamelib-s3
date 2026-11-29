#!/usr/bin/env python3
"""Bulk-upload a local directory into a bucket prefix (Tigris S3).

Usage:
  bulk_put.py <local-dir> <bucket> <prefix> [--threads N]

- Skips objects that already exist under the prefix with the same size
  (safe to re-run / resume).
- Sets Content-Type by file extension (RPG Maker assets included).
- Prints progress and a final summary; exit code 1 if any upload failed.
"""
import mimetypes
import os
import sys
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tigris_s3 import load_creds, request, find_texts  # noqa: E402

EXTRA_TYPES = {
    ".wasm": "application/wasm",
    ".rpgmvp": "application/octet-stream",
    ".rpgmvo": "application/octet-stream",
    ".rpgmvm": "application/octet-stream",
}


def content_type(path):
    ext = os.path.splitext(path)[1].lower()
    if ext in EXTRA_TYPES:
        return EXTRA_TYPES[ext]
    ct = mimetypes.guess_type(path)[0] or "application/octet-stream"
    if ct.startswith("text/") or ct in ("application/javascript",
                                        "application/json"):
        ct += "; charset=utf-8"
    return ct


def list_existing(ak, sk, endpoint, region, bucket, prefix):
    existing = {}
    token = ""
    while True:
        # SigV4 canonical query params MUST be sorted by name
        # (continuation-token < list-type < prefix), or Tigris
        # returns SignatureDoesNotMatch — learned 2026-11-29.
        params = {"list-type": "2",
                  "prefix": urllib.request.quote(prefix, safe="/")}
        if token:
            params["continuation-token"] = urllib.request.quote(token,
                                                                 safe="")
        q = "&".join(f"{k}={params[k]}" for k in sorted(params))
        s, d = request("GET", ak, sk, endpoint, region, "/" + bucket, query=q)
        if s != 200:
            print(f"list failed: HTTP {s}")
            print(d.decode("utf-8", errors="replace"))
            sys.exit(1)
        root = ET.fromstring(d)
        for contents in root.iter():
            if contents.tag.split("}")[-1] != "Contents":
                continue
            key = size = None
            for child in contents:
                name = child.tag.split("}")[-1]
                if name == "Key":
                    key = child.text
                elif name == "Size":
                    size = int(child.text)
            if key is not None:
                existing[key] = size
        truncated = find_texts(root, "ListBucketResult", "IsTruncated")
        if truncated and truncated[0] == "true":
            tokens = find_texts(root, "ListBucketResult",
                                "NextContinuationToken")
            token = tokens[0] if tokens else ""
            if not token:
                break
        else:
            break
    return existing


def main(argv):
    if len(argv) < 4:
        print(__doc__)
        return 2
    local_dir, bucket, prefix = argv[1], argv[2], argv[3].strip("/")
    threads = 8
    if "--threads" in argv:
        threads = int(argv[argv.index("--threads") + 1])
    ak, sk, endpoint, region = load_creds()

    files = []
    for root, _dirs, names in os.walk(local_dir):
        for name in names:
            full = os.path.join(root, name)
            rel = os.path.relpath(full, local_dir).replace(os.sep, "/")
            files.append((full, prefix + "/" + rel))
    print(f"local files: {len(files)}")

    existing = list_existing(ak, sk, endpoint, region, bucket, prefix)
    print(f"existing objects under {prefix}/: {len(existing)}")

    todo, skipped = [], 0
    for full, key in files:
        if existing.get(key) == os.path.getsize(full):
            skipped += 1
        else:
            todo.append((full, key))
    print(f"to upload: {len(todo)}, skipped (same size): {skipped}")

    def put_one(item):
        full, key = item
        with open(full, "rb") as f:
            body = f.read()
        s, d = request("PUT", ak, sk, endpoint, region,
                       "/" + bucket + "/" + urllib.request.quote(key, safe="/"),
                       body=body,
                       extra_headers={"Content-Type": content_type(full)})
        return key, s, d

    done = failed = 0
    failures = []
    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {pool.submit(put_one, item): item for item in todo}
        for fut in as_completed(futures):
            key, s, d = fut.result()
            if s == 200:
                done += 1
            else:
                failed += 1
                failures.append((key, s, d[:200]))
            if (done + failed) % 100 == 0:
                print(f"progress: {done + failed}/{len(todo)} "
                      f"(ok {done}, failed {failed})")
    print(f"SUMMARY uploaded={done} skipped={skipped} failed={failed}")
    for key, s, d in failures[:10]:
        print("FAILED", key, s, d)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
