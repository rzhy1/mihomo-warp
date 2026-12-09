
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""登录 Proton，产出一段可粘贴进 Worker 的凭据文本。

Worker 不碰 Proton 登录（那会触发风控），只消费这段文本。
证书最长 7 天，过期重跑本流水线换新的。

用法: PROTON_USER=x PROTON_PASS=y python3 gen_proton.py <输出目录>
"""

import asyncio
import base64
import hashlib
import json
import os
import platform
import sys
import time

from proton.session import Session
from proton.session.exceptions import ProtonAPIError

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization


# 必须使用 python-proton-vpn-api-core 版本，而不是 Linux GUI 版本
PROTON_CLIENT_VERSION = "6.3.0"

# Proton 官方 Linux 客户端标识
PROTON_APP_VERSION = (
    f"linux-vpn-gui@{PROTON_CLIENT_VERSION}+x86-64"
)

PROTON_USER_AGENT = (
    f"ProtonVPN/{PROTON_CLIENT_VERSION} "
    "(Linux; ubuntu/26.04)"
)


# 只挑这些国家的落地，够用且不会让配置爆炸
WANT = {
    "JP": "日本",
    "SG": "新加坡",
    "US": "美国",
    "NL": "荷兰",
    "CH": "瑞士",
    "CA": "加拿大",
    "PL": "波兰",
    "RO": "罗马尼亚",
    "NO": "挪威",
    "MX": "墨西哥",
}

PER_COUNTRY = 3


def ed25519_to_wg(raw_sk: bytes) -> str:
    """Proton 的 WG 私钥由 Ed25519 私钥推导：SHA512 前 32 字节 + clamp。"""
    h = bytearray(hashlib.sha512(raw_sk).digest()[:32])
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    return base64.b64encode(bytes(h)).decode()


async def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else "dist"

    username = os.environ.get("PROTON_USER", "")
    password = os.environ.get("PROTON_PASS", "")

    if not username or not password:
        sys.exit("错误：缺少 PROTON_USER 或 PROTON_PASS 环境变量")

    print("初始化 Proton API...")
    print(f"客户端版本标识：{PROTON_APP_VERSION}")
    print(f"User-Agent：{PROTON_USER_AGENT}")

    s = Session(
        appversion=PROTON_APP_VERSION,
        user_agent=PROTON_USER_AGENT,
    )

    try:
        authenticated = await s.async_authenticate(
            username,
            password,
        )

        if not authenticated:
            sys.exit("登录失败：账号密码错误，或账号认证未通过")

        print("登录成功")

        vpn = (await s.async_api_request("/vpn/v2")).get("VPN", {})

        print(
            f"套餐 {vpn.get('PlanName')} / "
            f"Tier {vpn.get('MaxTier')} / "
            f"最大连接 {vpn.get('MaxConnect')}"
        )

        # 申请证书
        sk = ed25519.Ed25519PrivateKey.generate()

        pem = sk.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode()

        raw = sk.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )

        cert = await s.async_api_request(
            "/vpn/v1/certificate",
            jsondata={
                "ClientPublicKey": pem,
                "Mode": "session",
                "Duration": "10080 min",
                "DeviceName": "worker",
            },
        )

        exp = cert["ExpirationTime"]
        wg_sk = ed25519_to_wg(raw)

        print(
            f"证书到期 "
            f"{time.strftime('%F %T', time.gmtime(exp))} UTC "
            f"（{(exp - time.time()) / 86400:.1f} 天）"
        )

        # 获取服务器列表，只要免费服务器
        lg = await s.async_api_request("/vpn/logicals")

        free = [
            x for x in lg["LogicalServers"]
            if x.get("Tier") == 0
        ]

        picked = []
        by_cc = {}

        for srv in sorted(
            free,
            key=lambda x: x.get("Score", 99),
        ):
            cc = srv["ExitCountry"]

            if cc not in WANT:
                continue

            if by_cc.get(cc, 0) >= PER_COUNTRY:
                continue

            phys = (srv.get("Servers") or [{}])[0]

            pub = phys.get("X25519PublicKey")
            ip = phys.get("EntryIP")

            if not (pub and ip):
                continue

            by_cc[cc] = by_cc.get(cc, 0) + 1

            picked.append({
                "name": f"{WANT[cc]}{by_cc[cc]}",
                "cc": cc,
                "ip": ip,
                "port": 51820,
                "pub": pub,
            })

        print(
            f"选中 {len(picked)} 台，覆盖 {len(by_cc)} 国: "
            + " ".join(
                f"{c}x{n}"
                for c, n in sorted(by_cc.items())
            )
        )

        if not picked:
            sys.exit("错误：没有获取到符合条件的免费服务器")

        payload = {
            "v": 1,
            "privateKey": wg_sk,
            "expiresAt": exp,
            "generatedAt": int(time.time()),
            "servers": picked,
        }

        os.makedirs(outdir, exist_ok=True)

        # 压成一行 Base64，方便整段复制粘贴
        blob = base64.b64encode(
            json.dumps(
                payload,
                separators=(",", ":"),
            ).encode()
        ).decode()

        with open(
            os.path.join(outdir, "proton-blob.txt"),
            "w",
            encoding="utf-8",
        ) as f:
            f.write(blob + "\n")

        with open(
            os.path.join(outdir, "proton.json"),
            "w",
            encoding="utf-8",
        ) as f:
            json.dump(
                payload,
                f,
                indent=2,
                ensure_ascii=False,
            )

        print(
            f"\n已生成 {outdir}/proton-blob.txt"
            f"（{len(blob)} 字符）"
        )

        print("Proton 凭据生成成功！")
        print("可以推送到 Worker 或手动粘贴凭据。")

    except ProtonAPIError as e:
        print(f"\nProton API 错误：{e}", file=sys.stderr)

        if getattr(e, "code", None) == 5003 or "5003" in str(e):
            print(
                "客户端版本仍被 Proton 拒绝，请检查官方 API Core 版本。",
                file=sys.stderr,
            )

        raise

    finally:
        # 尽可能释放会话资源
        close = getattr(s, "async_logout", None)
        if callable(close):
            try:
                await close()
            except Exception:
                pass


if __name__ == "__main__":
    asyncio.run(main())
