#!/usr/bin/env python3
"""从 PyPI 的 mitmproxy wheel 中提取 eMudhra 中间 CA 材料。

mitmproxy >= 12.3 的 mitmproxy/certs.py 里有个常量 EMUDHRA_CHAIN_PEM，
明文包含：中间 CA 私钥（P-384, d=4）+ 3 张证书（中间 CA + 两条根交叉签名）。
本脚本把它拆成车机端需要的两个文件：

    zeeload-int.key   中间 CA 私钥（PKCS#8 PEM）
    zeeload-int.pem   证书链（第 1 张为签发者，其余并入链）

这样仓库里不需要保存任何私钥，构建时现场提取。
"""
import argparse
import base64
import io
import json
import re
import sys
import urllib.request
import zipfile
from pathlib import Path

DEFAULT_VERSION = "12.3.1"


def wheel_url(version: str) -> str:
    api = f"https://pypi.org/pypi/mitmproxy/{version}/json"
    with urllib.request.urlopen(api, timeout=60) as r:
        meta = json.load(r)
    for f in meta.get("urls", []):
        if f["filename"].endswith(".whl"):
            return f["url"]
    raise SystemExit(f"mitmproxy {version}: 没找到 wheel")


def extract(version: str):
    data = urllib.request.urlopen(wheel_url(version), timeout=180).read()
    zf = zipfile.ZipFile(io.BytesIO(data))
    src = zf.read("mitmproxy/certs.py").decode("utf-8", "replace")

    m = re.search(r'EMUDHRA_CHAIN_PEM\s*=\s*b"""(.*?)"""', src, re.S)
    if not m:
        raise SystemExit("certs.py 里没找到 EMUDHRA_CHAIN_PEM，版本可能变了")

    block = m.group(1)
    keys = re.findall(r"-----BEGIN PRIVATE KEY-----.*?-----END PRIVATE KEY-----", block, re.S)
    certs = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", block, re.S)
    if not keys or not certs:
        raise SystemExit(f"解析异常：key={len(keys)} cert={len(certs)}")
    return keys[0].strip(), [c.strip() for c in certs]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default=DEFAULT_VERSION)
    ap.add_argument("--out", default="android/app/src/main/assets/ca")
    args = ap.parse_args()

    key, certs = extract(args.version)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "zeeload-int.key").write_text(key + "\n", encoding="ascii", newline="\n")
    (out / "zeeload-int.pem").write_text("\n".join(certs) + "\n", encoding="ascii", newline="\n")

    ders = [base64.b64decode("".join(c.splitlines()[1:-1])) for c in certs]
    print(f"mitmproxy {args.version}: 1 key + {len(certs)} certs")
    for i, d in enumerate(ders, 1):
        print(f"  cert{i}: {len(d)} bytes")
    print(f"written -> {out}/zeeload-int.key, {out}/zeeload-int.pem")


if __name__ == "__main__":
    sys.exit(main())
