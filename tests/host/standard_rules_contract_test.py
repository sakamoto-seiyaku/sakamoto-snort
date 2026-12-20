#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Contract test for the curated low-false-positive sakamoto-standard rule pack."""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PACK = ROOT / "crates/control-ipc/assets/standard/sakamoto-standard-2026.12.tsv"

LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

PROTECTED_ALLOWLIST = [
    "google.com", "www.google.com", "accounts.google.com", "mail.google.com",
    "drive.google.com", "docs.google.com", "maps.google.com", "play.google.com",
    "photos.google.com", "calendar.google.com", "meet.google.com", "translate.google.com",
    "googleapis.com", "www.googleapis.com", "fcm.googleapis.com", "storage.googleapis.com",
    "fonts.googleapis.com", "maps.googleapis.com", "oauth2.googleapis.com",
    "gstatic.com", "fonts.gstatic.com", "ssl.gstatic.com", "www.gstatic.com",
    "googleusercontent.com", "lh3.googleusercontent.com", "android.clients.google.com",
    "mtalk.google.com", "connectivitycheck.gstatic.com", "clients3.google.com",
    "dns.google", "youtube.com", "www.youtube.com", "m.youtube.com", "youtu.be",
    "googlevideo.com", "ytimg.com", "i.ytimg.com", "s.ytimg.com",
    "apple.com", "www.apple.com", "icloud.com", "www.icloud.com", "appleid.apple.com",
    "itunes.apple.com", "apps.apple.com", "push.apple.com", "mesu.apple.com",
    "gs.apple.com", "ocsp.apple.com", "swscan.apple.com", "cdn-apple.com",
    "mzstatic.com", "is1-ssl.mzstatic.com", "aaplimg.com",
    "microsoft.com", "www.microsoft.com", "login.microsoftonline.com", "login.live.com",
    "account.microsoft.com", "outlook.live.com", "outlook.office365.com",
    "graph.microsoft.com", "teams.microsoft.com", "onedrive.live.com",
    "windowsupdate.com", "update.microsoft.com", "download.windowsupdate.com",
    "bing.com", "www.bing.com", "msn.com", "www.msn.com", "live.com",
    "office.com", "office365.com", "azure.com", "azureedge.net", "msecnd.net",
    "github.com", "api.github.com", "raw.githubusercontent.com", "objects.githubusercontent.com",
    "gist.github.com", "githubassets.com", "gitlab.com", "bitbucket.org",
    "cloudflare.com", "www.cloudflare.com", "dash.cloudflare.com", "cdnjs.cloudflare.com",
    "cloudflare-dns.com", "one.one.one.one", "workers.dev", "pages.dev",
    "dns.quad9.net", "dns.adguard-dns.com", "dns.nextdns.io",
    "amazonaws.com", "s3.amazonaws.com", "cloudfront.net", "akamaized.net",
    "akamaihd.net", "akamai.net", "fastly.net", "fastlylb.net",
    "jsdelivr.net", "cdn.jsdelivr.net", "unpkg.com", "esm.sh",
    "amazon.com", "www.amazon.com", "aws.amazon.com", "images-na.ssl-images-amazon.com",
    "whatsapp.com", "web.whatsapp.com", "whatsapp.net", "telegram.org", "t.me",
    "signal.org", "discord.com", "cdn.discordapp.com", "discordapp.com", "discord.gg",
    "slack.com", "app.slack.com", "files.slack.com", "zoom.us", "us02web.zoom.us",
    "netflix.com", "www.netflix.com", "nflxvideo.net", "nflximg.net",
    "spotify.com", "open.spotify.com", "api.spotify.com", "scdn.co",
    "twitch.tv", "www.twitch.tv", "api.twitch.tv", "ttvnw.net",
    "reddit.com", "www.reddit.com", "old.reddit.com", "i.redd.it", "v.redd.it",
    "x.com", "api.x.com", "twitter.com", "api.twitter.com", "twimg.com", "pbs.twimg.com",
    "facebook.com", "www.facebook.com", "m.facebook.com", "fbcdn.net", "messenger.com",
    "instagram.com", "www.instagram.com", "i.instagram.com", "cdninstagram.com",
    "linkedin.com", "www.linkedin.com", "licdn.com", "media.licdn.com",
    "pinterest.com", "www.pinterest.com", "pinimg.com", "snapchat.com", "tiktok.com",
    "wikipedia.org", "en.wikipedia.org", "zh.wikipedia.org", "upload.wikimedia.org",
    "stackoverflow.com", "stackexchange.com", "npmjs.org", "registry.npmjs.org",
    "crates.io", "static.crates.io", "rust-lang.org", "pypi.org", "files.pythonhosted.org",
    "docker.com", "hub.docker.com", "registry-1.docker.io", "ghcr.io", "gcr.io", "quay.io",
    "debian.org", "deb.debian.org", "security.debian.org", "ubuntu.com", "archive.ubuntu.com",
    "archlinux.org", "fedoraproject.org", "kernel.org", "gnu.org", "mozilla.org",
    "addons.mozilla.org", "aus5.mozilla.org", "firefox.com",
    "qq.com", "www.qq.com", "weixin.qq.com", "wx.qq.com", "mp.weixin.qq.com",
    "res.wx.qq.com", "qlogo.cn", "gtimg.cn", "wechat.com",
    "alipay.com", "www.alipay.com", "openapi.alipay.com", "alipayobjects.com",
    "taobao.com", "www.taobao.com", "m.taobao.com", "tmall.com", "alicdn.com",
    "aliyun.com", "aliyuncs.com", "oss-cn-hangzhou.aliyuncs.com",
    "jd.com", "www.jd.com", "360buyimg.com", "pinduoduo.com",
    "baidu.com", "www.baidu.com", "map.baidu.com", "pan.baidu.com", "baidustatic.com",
    "bilibili.com", "www.bilibili.com", "api.bilibili.com", "hdslb.com", "bilivideo.com",
    "zhihu.com", "www.zhihu.com", "zhimg.com", "douyin.com", "toutiao.com",
    "weibo.com", "m.weibo.cn", "sinaimg.cn", "meituan.com", "dianping.com",
    "amap.com", "restapi.amap.com", "163.com", "mail.163.com", "music.163.com",
    "iqiyi.com", "youku.com", "mgtv.com", "sohu.com", "sina.com.cn",
    "xiaomi.com", "www.xiaomi.com", "mi.com", "account.xiaomi.com", "miui.com",
    "huawei.com", "consumer.huawei.com", "hicloud.com", "grs.hicloud.com",
    "oppo.com", "oneplus.com", "samsung.com", "account.samsung.com", "galaxystore.samsung.com",
    "stripe.com", "api.stripe.com", "js.stripe.com", "checkout.stripe.com",
    "paypal.com", "www.paypal.com", "api.paypal.com", "paypalobjects.com",
    "visa.com", "mastercard.com", "unionpay.com", "chase.com", "bankofamerica.com",
    "icbc.com.cn", "cmbchina.com", "ccb.com", "boc.cn", "abchina.com",
    "dropbox.com", "www.dropbox.com", "dropboxusercontent.com",
    "notion.so", "www.notion.so", "figma.com", "linear.app", "openai.com", "api.openai.com",
    "anthropic.com", "api.anthropic.com", "huggingface.co", "vercel.com", "netlify.com",
    "steamstatic.com", "steampowered.com", "steamcommunity.com", "epicgames.com",
    "nvidia.com", "www.nvidia.com", "download.nvidia.com", "amd.com", "intel.com",
    "yahoo.com", "www.yahoo.com", "mail.yahoo.com", "ebay.com", "www.ebay.com",
    "nytimes.com", "bbc.co.uk", "reuters.com", "theguardian.com", "bloomberg.com",
    "uber.com", "airbnb.com", "booking.com", "expedia.com", "trip.com",
]


def valid_domain(d: str) -> bool:
    if not d or len(d) > 253 or "." not in d:
        return False
    return all(LABEL_RE.match(label) for label in d.split("."))


def main() -> int:
    assert PACK.exists(), f"missing standard pack: {PACK}"
    assert len(set(PROTECTED_ALLOWLIST)) >= 220

    seen = set()
    counts = {"ads": 0, "telemetry": 0, "tracking": 0}
    descendants = set()
    exact = set()

    for lineno, raw in enumerate(PACK.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        assert len(parts) == 4, f"line {lineno}: expected 4 columns, got {len(parts)}"
        cat, match, domain, conf = parts
        assert cat in counts, f"line {lineno}: invalid category {cat}"
        assert match in ("exact", "descendants"), f"line {lineno}: invalid match {match}"
        assert conf in ("high", "medium"), f"line {lineno}: invalid confidence {conf}"
        assert valid_domain(domain), f"line {lineno}: invalid domain {domain}"
        assert domain not in seen, f"line {lineno}: duplicate domain {domain}"
        seen.add(domain)
        counts[cat] += 1
        if match == "descendants":
            descendants.add(domain)
        else:
            exact.add(domain)

    total = sum(counts.values())
    assert total >= 10_000, f"expected >= 10000 domains, got {total}"
    assert all(c >= 1_000 for c in counts.values()), f"category count too low: {counts}"

    for safe in PROTECTED_ALLOWLIST:
        assert safe not in exact, f"false positive exact match on protected {safe}"
        parts = safe.split(".")
        for i in range(len(parts) - 1):
            suffix = ".".join(parts[i:])
            assert suffix not in descendants, (
                f"false positive descendants match '{suffix}' on protected '{safe}'"
            )

    print(
        f"PASS standard_rules_contract: total={total} "
        f"ads={counts['ads']} telemetry={counts['telemetry']} tracking={counts['tracking']} "
        f"allowlist_checked={len(set(PROTECTED_ALLOWLIST))} fp=0"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
