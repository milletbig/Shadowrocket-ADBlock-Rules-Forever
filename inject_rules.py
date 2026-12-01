import re
import os
import sys
import time
import json
import urllib.request
import urllib.parse
from datetime import datetime, timedelta, timezone

# 版本信息
VERSION = "1.7.000"

# 上游发布地址前缀（release 分支）
UPSTREAM_RELEASE_BASE = (
    "https://raw.githubusercontent.com/Johnshall/"
    "Shadowrocket-ADBlock-Rules-Forever/release/"
)

# 拉取与校验参数
DOWNLOAD_ATTEMPTS = 3              # 单个文件最多尝试次数（含首次）
DOWNLOAD_TIMEOUT = 60              # 单次请求超时（秒）
RETRY_BACKOFF_SECONDS = 2          # 重试间隔基数，按 2s、4s 递增
DOWNLOAD_INTERVAL_SECONDS = 1      # 相邻文件下载间隔，规避 GitHub Raw 突发限流
MIN_SIZE_RATIO = 0.5               # 新文件不足本地旧文件该比例时，视为内容截断

# 注入类文件（黑名单两种版本）的校验阈值
INJECTED_MIN_CONF_BYTES = 16 * 1024
INJECTED_MIN_RULE_LINES = 100
# 纯同步类文件的校验阈值（需兼容 sr_backcn.conf 等小体积配置）
SYNC_MIN_CONF_BYTES = 512
SYNC_MIN_RULE_LINES = 1


def _mirror_target(name, label):
    """构造「仅同步、不注入」的配置目标。"""
    return {
        "name": name,
        "label": label,
        "url_env": None,
        "default_url": UPSTREAM_RELEASE_BASE + name,
        "required": False,
        "inject": False,
        "min_bytes": SYNC_MIN_CONF_BYTES,
        "min_rules": SYNC_MIN_RULE_LINES,
    }


# ==========================================
# 同步目标清单：单次执行依次完成每个文件的
# 「上游拉取 → 完整性校验 →（可选）规则注入」
# ==========================================
# required=True：该文件是构建必需品，拉取失败时本次构建中止；
# required=False：拉取失败时自动降级（沿用本地副本或跳过），不影响其余文件；
# inject=True：在同步基础上追加自定义规则注入。
CONFIG_TARGETS = [
    {
        "name": "sr_top500_banlist.conf",
        "label": "黑名单（不含广告过滤）",
        "url_env": "UPSTREAM_URL",
        "default_url": UPSTREAM_RELEASE_BASE + "sr_top500_banlist.conf",
        "required": True,
        "inject": True,
        "min_bytes": INJECTED_MIN_CONF_BYTES,
        "min_rules": INJECTED_MIN_RULE_LINES,
    },
    {
        "name": "sr_top500_banlist_ad.conf",
        "label": "黑名单 + 广告过滤",
        "url_env": "UPSTREAM_URL_AD",
        "default_url": UPSTREAM_RELEASE_BASE + "sr_top500_banlist_ad.conf",
        "required": False,
        "inject": True,
        "min_bytes": INJECTED_MIN_CONF_BYTES,
        "min_rules": INJECTED_MIN_RULE_LINES,
    },
    _mirror_target("sr_top500_whitelist.conf", "白名单（不含广告过滤）"),
    _mirror_target("sr_top500_whitelist_ad.conf", "白名单 + 广告过滤"),
    _mirror_target("sr_cnip.conf", "国内外划分（不含广告过滤）"),
    _mirror_target("sr_cnip_ad.conf", "国内外划分 + 广告过滤"),
    _mirror_target("sr_backcn.conf", "回国规则（不含广告过滤）"),
    _mirror_target("sr_backcn_ad.conf", "回国规则 + 广告过滤"),
    _mirror_target("sr_direct_banad.conf", "全局直连 + 去广告"),
    _mirror_target("sr_proxy_banad.conf", "全局代理 + 去广告"),
    _mirror_target("sr_ad_only.conf", "仅去广告规则"),
    _mirror_target("sr_adb.conf", "去广告规则（adb）"),
    _mirror_target("lazy.conf", "懒人配置"),
    _mirror_target("lazy_group.conf", "懒人配置（含策略组）"),
]

# 规则行匹配（形如 "TYPE,内容,策略"），用于条目统计与去重
rule_line = re.compile(r'^[A-Z][A-Z0-9-]*,')

# 已注入的自定义规则块（用于降级沿用本地副本时先剥离旧块，保证重复注入幂等）
EXISTING_CUSTOM_BLOCK_RE = re.compile(
    r'# ={10,}\r?\n'
    r'# 👇👇👇 自定义规则开始 👇👇👇\r?\n'
    r'# ={10,}\r?\n'
    r'.*?'
    r'# ={10,}\r?\n'
    r'# 👆👆👆 自定义规则结束 👆👆👆\r?\n'
    r'# ={10,}\r?\n*',
    re.S
)

# 需要追加到 hostname 的 MITM 域名
MITM_HOSTS = ("*.ddgksf2013.top", "hub.kelee.one")

# 注入锚点：兼容「未包含广告过滤」与「包含广告过滤」两种上游头部注释
ANCHOR_RE = re.compile(
    r'(\[Rule\]\s*#\s*#\s*黑名单中包含了 GFWList 中定义的无法访问的网站，剩下的网站直连。'
    r'\s*#\s*(?:未包含广告过滤|包含广告过滤)\s*#)'
)

# 脚本计时起点与构建时间（固定使用北京时间，精确到分钟）
START_TIME = time.perf_counter()
BUILD_TIME = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M")

# 自定义规则块
custom_rules = """
# ==========================================
# 👇👇👇 自定义规则开始 👇👇👇
# ==========================================

# 拦截 STUN 流量 (防止 WebRTC 真实 IP 泄露)
# 仅拦截已知的公共 STUN 探测服务器域名；
# 不再按 DST-PORT 3478/5349 全局拦截，也不再使用 DOMAIN-KEYWORD,stun 宽匹配，
# 避免误伤 FaceTime / 微信语音等依赖 ICE 打洞的正常 UDP 流量。
DOMAIN-SUFFIX,stun.l.google.com,REJECT
DOMAIN-SUFFIX,stun1.l.google.com,REJECT
DOMAIN-SUFFIX,stun2.l.google.com,REJECT
DOMAIN-SUFFIX,stun3.l.google.com,REJECT
DOMAIN-SUFFIX,stun4.l.google.com,REJECT
DOMAIN-SUFFIX,stun.services.mozilla.com,REJECT
DOMAIN-SUFFIX,stunserver.stunprotocol.org,REJECT
DOMAIN-SUFFIX,stun.browserleaks.com,REJECT
DOMAIN-SUFFIX,stun.cloudflare.com,REJECT
DOMAIN-SUFFIX,global.stun.twilio.com,REJECT
DOMAIN-SUFFIX,stun.voip.blackberry.com,REJECT
DOMAIN-SUFFIX,stun.sipgate.net,REJECT
DOMAIN-SUFFIX,stun.ekiga.net,REJECT
DOMAIN-SUFFIX,stun.ideasip.com,REJECT

# ==========================================
# Apple 中国区直连白名单 —— 必须前置于所有 Apple RULE-SET
# 上游 iCloud.list 同样包含 icloud.com.cn / icloud-content.com.cn 等域名，
# 且动作为 PROXY；若不前置，国内节点会被规则集抢占并绕行海外出口。
# ==========================================
DOMAIN-SUFFIX,apple.com.cn,DIRECT
DOMAIN-SUFFIX,icloud.com.cn,DIRECT
DOMAIN-SUFFIX,icloud-content.com.cn,DIRECT
DOMAIN-SUFFIX,icloud.net.cn,DIRECT
DOMAIN-SUFFIX,icloud.cn,DIRECT
DOMAIN-SUFFIX,appleicloud.cn,DIRECT
DOMAIN-SUFFIX,apple-icloud.cn,DIRECT
DOMAIN-SUFFIX,icloudapple.cn,DIRECT
DOMAIN-SUFFIX,icloud-apple.cn,DIRECT
DOMAIN-SUFFIX,gs-loc-cn.apple.com,DIRECT
DOMAIN,captive.apple.com,DIRECT

# ==========================================
# Apple Siri / 语音助手直连 —— 必须前置于 AppleProxy RULE-SET
# 上游 AppleProxy.list 含 api-glb-sea.smoot.apple.com、gspe1-ssl.ls.apple.com（PROXY），
# 若后置会被规则集抢占。
# ==========================================
DOMAIN-SUFFIX,guzzoni.apple.com,DIRECT
DOMAIN-SUFFIX,smoot.apple.com,DIRECT
DOMAIN-SUFFIX,siri.apple.com,DIRECT

RULE-SET,https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/refs/heads/master/rule/Shadowrocket/AppleProxy/AppleProxy.list,PROXY
RULE-SET,https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/refs/heads/master/rule/Shadowrocket/iCloud/iCloud.list,PROXY
RULE-SET,https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/refs/heads/master/rule/Shadowrocket/iCloudPrivateRelay/iCloudPrivateRelay.list,PROXY
RULE-SET,https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/refs/heads/master/rule/Shadowrocket/Duolingo/Duolingo.list,PROXY
RULE-SET,https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/refs/heads/master/rule/Shadowrocket/PayPal/PayPal.list,PROXY
RULE-SET,https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/refs/heads/master/rule/Shadowrocket/Twitter/Twitter.list,PROXY
RULE-SET,https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/refs/heads/master/rule/Shadowrocket/Google/Google.list,PROXY
RULE-SET,https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/refs/heads/master/rule/Shadowrocket/YouTube/YouTube.list,PROXY
RULE-SET,https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/refs/heads/master/rule/Shadowrocket/Notion/Notion.list,PROXY
RULE-SET,https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/refs/heads/master/rule/Shadowrocket/TikTok/TikTok.list,PROXY
RULE-SET,https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/refs/heads/master/rule/Shadowrocket/OneDrive/OneDrive.list,PROXY
RULE-SET,https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/refs/heads/master/rule/Shadowrocket/Binance/Binance.list,DIRECT

# 疑似Binance域名走直连
DOMAIN-SUFFIX,binancezh.cc,DIRECT
DOMAIN-SUFFIX,www.binance.top,DIRECT
DOMAIN-SUFFIX,binance.org,DIRECT
DOMAIN-SUFFIX,binancezh.biz,DIRECT
DOMAIN-SUFFIX,binance-cn.com,DIRECT
DOMAIN-SUFFIX,binance.com,DIRECT
DOMAIN-SUFFIX,binancezh.io,DIRECT
DOMAIN-SUFFIX,binancezh.jp,DIRECT
# 疑似Binance美国域名走代理
DOMAIN-SUFFIX,binance.us,PROXY

# Bitwarden
DOMAIN-SUFFIX,bitwarden.com,PROXY

# Telegram 媒体 CDN（上游仅有 cdn4/cdn5 精确规则，此处用后缀覆盖 cdn1~cdnN）
DOMAIN-SUFFIX,cdn-telegram.org,PROXY

# e充电 去广告
DOMAIN-SUFFIX,flytechtj.com,REJECT
DOMAIN-SUFFIX,puata.info,REJECT
# e充电 隐私防追踪 & 崩溃日志上报
DOMAIN-SUFFIX,yxyylog.echargenet.com,REJECT
DOMAIN-SUFFIX,adash-evone.echargenet.com,REJECT
DOMAIN,pro.bugly.qq.com,REJECT

# Apple Push / APNs —— 全部直连，避免代理长连接抖动导致推送/来电延迟
DOMAIN-SUFFIX,push.apple.com,DIRECT
DOMAIN-SUFFIX,gateway.push.apple.com,DIRECT
DOMAIN-SUFFIX,api.push.apple.com,DIRECT
DOMAIN-SUFFIX,sandbox.push.apple.com,DIRECT

# Apple Relay（Private Cloud Compute）—— 保持代理，不做直连
DOMAIN-SUFFIX,apple-relay.akamaized.net,PROXY
DOMAIN-SUFFIX,apple-relay.apple.com,PROXY
DOMAIN-SUFFIX,apple-relay.cloudflare.com,PROXY
DOMAIN-SUFFIX,apple-relay.fastly-edge.com,PROXY
DOMAIN-SUFFIX,apple-relay.mask.apple-dns.net,PROXY

# Apple services that may need PROXY
DOMAIN,www-cdn.icloud.com.akadns.net,PROXY
DOMAIN-SUFFIX,aaplimg.com,PROXY
DOMAIN-SUFFIX,apple-cloudkit.com,PROXY
DOMAIN-SUFFIX,apple.co,PROXY
DOMAIN-SUFFIX,apple.com,PROXY
DOMAIN-SUFFIX,apple.news,PROXY
DOMAIN-SUFFIX,appstore.com,PROXY
DOMAIN-SUFFIX,cdn-apple.com,PROXY
DOMAIN-SUFFIX,icloud-content.com,PROXY
DOMAIN-SUFFIX,icloud.com,PROXY
DOMAIN-SUFFIX,me.com,PROXY
DOMAIN-SUFFIX,mzstatic.com,PROXY

# ==========================================
# 👆👆👆 自定义规则结束 👆👆👆
# ==========================================
"""

# 1. 需要在原上游中精准删除的域名列表
domains_to_remove = [
    "binancezh.cc",
    "www.binance.top",
    "binance.org",
    "binancezh.biz",
    "binance-cn.com",
    "binance.com",
    "binancezh.io",
    "binancezh.jp",
    "binance.us",
    "gs-loc-cn.apple.com"
]

# 2. 需要在原上游中精准删除的其他规则/链接列表
rules_to_remove = [
    "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Shadowrocket/AppleNews/AppleNews.list"
]


# ==========================================
# 0. 通知发送能力（提前定义，失败场景也能告警）
# ==========================================
def send_pushdeer(title, desp):
    pushkey = os.environ.get("PUSHDEER_KEY")
    if not pushkey:
        print("未配置 PUSHDEER_KEY 环境变量，跳过发送通知。")
        return

    url = "https://api2.pushdeer.com/message/push"
    data = urllib.parse.urlencode({
        'pushkey': pushkey,
        'text': title,
        'desp': desp
    }).encode('utf-8')

    try:
        req = urllib.request.Request(url, data=data)
        with urllib.request.urlopen(req) as response:
            result = json.loads(response.read().decode('utf-8'))
            if result.get('code') == 0:
                print("PushDeer 通知发送成功！")
            else:
                print(f"PushDeer 通知发送异常: {result}")
    except Exception as e:
        print(f"PushDeer 通知发送失败: {e}")


# ==========================================
# 1. 上游拉取、完整性校验与失败降级
# ==========================================
def validate_conf_text(text, min_bytes, min_rules, require_general):
    """校验上游配置内容是否完整可用，返回 (是否通过, 原因, 规则行数)。"""
    if not text.strip():
        return False, "内容为空", 0

    byte_size = len(text.encode("utf-8"))
    if byte_size < min_bytes:
        return False, f"文件体积异常（仅 {byte_size:,} 字节，低于 {min_bytes:,} 字节下限）", 0

    if text.lstrip().startswith("<"):
        return False, "响应内容疑似 HTML 错误页（而非规则配置）", 0

    if "[Rule]" not in text:
        return False, "缺少 [Rule] 配置段", 0
    if require_general and "[General]" not in text:
        return False, "缺少 [General] 配置段", 0

    rule_count = sum(1 for line in text.split("\n") if rule_line.match(line.strip()))
    if rule_count < min_rules:
        return False, f"规则行数量异常（仅 {rule_count} 条，低于 {min_rules} 条下限）", rule_count

    return True, "", rule_count


def fetch_upstream(url):
    """下载上游配置，返回原始字节内容。"""
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"Shadowrocket-Rules-Injector/{VERSION}",
            "Cache-Control": "no-cache",
        },
    )
    with urllib.request.urlopen(req, timeout=DOWNLOAD_TIMEOUT) as response:
        return response.read()


def sync_target(target):
    """拉取单个目标文件（含重试、校验与降级），返回处理结果。"""
    path = target["name"]
    env_url = os.environ.get(target["url_env"], "").strip() if target["url_env"] else ""
    url = env_url or target["default_url"]
    started = time.perf_counter()
    last_reason = ""
    attempts = 0

    for attempt in range(1, DOWNLOAD_ATTEMPTS + 1):
        attempts = attempt
        try:
            raw = fetch_upstream(url)
            text = raw.decode("utf-8")
            ok, reason, rule_count = validate_conf_text(
                text, target["min_bytes"], target["min_rules"], target["inject"])

            # 完整性校验：与本地旧副本对比，防止截断内容覆盖正常文件
            if ok and os.path.exists(path):
                old_size = os.path.getsize(path)
                if old_size > 0 and len(raw) < old_size * MIN_SIZE_RATIO:
                    ok = False
                    reason = (
                        f"新文件仅 {len(raw):,} 字节，不足本地旧文件 {old_size:,} 字节的 "
                        f"{MIN_SIZE_RATIO:.0%}，疑似内容截断"
                    )

            if ok:
                tmp_path = path + ".part"
                try:
                    with open(tmp_path, "wb") as f:
                        f.write(raw)
                    os.replace(tmp_path, path)
                finally:
                    if os.path.exists(tmp_path):
                        os.remove(tmp_path)
                print(f"[{path}] 上游拉取成功（第 {attempt} 次尝试，{rule_count:,} 条规则）。")
                return {
                    "target": target,
                    "path": path,
                    "url": url,
                    "status": "success",
                    "attempts": attempt,
                    "duration": time.perf_counter() - started,
                    "rule_count": rule_count,
                    "size": len(raw),
                    "reason": "",
                    "note": "",
                }

            last_reason = reason
            print(f"[{path}] 第 {attempt}/{DOWNLOAD_ATTEMPTS} 次校验未通过：{reason}")

        except Exception as exc:
            last_reason = f"{type(exc).__name__}: {exc}"
            print(f"[{path}] 第 {attempt}/{DOWNLOAD_ATTEMPTS} 次拉取失败：{last_reason}")

        if attempt < DOWNLOAD_ATTEMPTS:
            time.sleep(RETRY_BACKOFF_SECONDS * attempt)

    duration = time.perf_counter() - started

    # 降级：非必需文件在拉取失败后沿用本地已有副本
    if not target["required"] and os.path.exists(path) and os.path.getsize(path) > 0:
        try:
            with open(path, "r", encoding="utf-8", newline="") as f:
                local_text = f.read()
            local_ok, local_reason, local_rule_count = validate_conf_text(
                local_text, target["min_bytes"], target["min_rules"], target["inject"])
        except Exception as exc:
            local_ok, local_reason, local_rule_count = False, f"{type(exc).__name__}: {exc}", 0

        if local_ok:
            print(f"[{path}] 上游拉取失败，已降级沿用本地副本（{local_rule_count:,} 条规则）。")
            return {
                "target": target,
                "path": path,
                "url": url,
                "status": "degraded",
                "attempts": attempts,
                "duration": duration,
                "rule_count": local_rule_count,
                "size": os.path.getsize(path),
                "reason": last_reason,
                "note": "已降级沿用本地副本",
            }

        last_reason = f"{last_reason}；本地副本同样不可用（{local_reason}）"

    if target["required"]:
        print(f"[{path}] 必需文件上游拉取失败，本次构建中止（不采用本地旧副本）：{last_reason}")
        note = "必需文件拉取失败，流程已中止"
    else:
        print(f"[{path}] 上游拉取失败，且无可用本地副本，已跳过该文件：{last_reason}")
        note = "无可用本地副本，已跳过该文件"

    return {
        "target": target,
        "path": path,
        "url": url,
        "status": "failed",
        "attempts": attempts,
        "duration": duration,
        "rule_count": 0,
        "size": 0,
        "reason": last_reason,
        "note": note,
    }


# ==========================================
# 2. 单文件规则注入
# ==========================================
def inject_into(item):
    """对单个已就绪的配置文件执行过滤、注入、规范化、去重与 MITM 追加。"""
    path = item["path"]
    with open(path, 'r', encoding='utf-8', newline='') as f:
        content = f.read()

    newline = "\r\n" if "\r\n" in content else "\n"

    # 降级沿用本地副本时，文件内可能已存在上次注入的规则块，先剥离以保证幂等
    if EXISTING_CUSTOM_BLOCK_RE.search(content):
        content = EXISTING_CUSTOM_BLOCK_RE.sub("", content, count=1)

    # 上游原始条目数（规则行）
    upstream_rule_count = sum(1 for line in content.split('\n') if rule_line.match(line.strip()))

    # 2.1 过滤掉旧的规则（Binance 和 AppleNews）
    filtered_lines = []
    removed_upstream_count = 0
    for line in content.split('\n'):
        if not line.strip().startswith('#'):
            # 检查是否命中要删除的 Binance 域名
            if any(f",{domain}," in line for domain in domains_to_remove):
                removed_upstream_count += 1
                continue

            # 检查是否命中要删除的具体 RULE-SET 链接
            if any(rule in line for rule in rules_to_remove):
                removed_upstream_count += 1
                continue

        filtered_lines.append(line)

    content = '\n'.join(filtered_lines)

    # 2.2 插入自定义规则块
    match = ANCHOR_RE.search(content)
    anchor_matched = match is not None
    if match:
        # 统一插入格式：锚点行 → 自定义块 → 两个空行 → 原上游内容，保证重复注入结果一致
        remainder = content[match.end():].lstrip("\r\n")
        content = (
            content[:match.end()]
            + newline + custom_rules.strip() + newline * 3
            + remainder
        )
    else:
        # 兜底防错
        content = content.replace('[Rule]', '[Rule]' + newline + custom_rules.strip() + newline, 1)

    # 校验自定义规则注入结果（按单条规则逐一核对是否存在）
    injected_rule_lines = [
        line.strip() for line in custom_rules.strip().split('\n')
        if line.strip() and not line.strip().startswith('#')
    ]
    content_line_set = {line.strip() for line in content.split('\n')}
    inject_failed = [line for line in injected_rule_lines if line not in content_line_set]
    inject_ok = len(injected_rule_lines) - len(inject_failed)

    # 2.3 统一策略动作大小写
    # [ \t]* 只匹配空格和制表符，不匹配换行符。
    # (?=\r|\n|$|#) 是前瞻断言，只判断后面是不是换行或注释，但不去替换它们。
    content = re.sub(r',[ \t]*Proxy[ \t]*(?=\r|\n|$|#)', r',PROXY', content, flags=re.IGNORECASE)
    content = re.sub(r',[ \t]*direct[ \t]*(?=\r|\n|$|#)', r',DIRECT', content, flags=re.IGNORECASE)

    # 2.4 去除完全重复的规则行（保留首次出现的位置与策略）
    # 只处理形如 "TYPE,内容,策略" 的规则行，不触碰 [Section] 段头与 hostname 等配置行。
    pre_dedup_rule_count = sum(1 for line in content.split('\n') if rule_line.match(line.strip()))
    seen_rules = set()
    deduped_lines = []
    removed_duplicates = 0
    for line in content.split('\n'):
        key = line.strip()
        if rule_line.match(key):
            if key in seen_rules:
                removed_duplicates += 1
                continue
            seen_rules.add(key)
        deduped_lines.append(line)
    content = '\n'.join(deduped_lines)
    post_dedup_rule_count = len(seen_rules)

    # 2.5 追加 MITM hostname（按整行判断，避免重复运行时重复追加）
    def _append_mitm_hosts(match):
        line = match.group(0)
        if "*.googlevideo.com" not in line.lower():
            return line
        missing = [host for host in MITM_HOSTS if host.lower() not in line.lower()]
        return line + "".join(f",{host}" for host in missing)

    content = re.sub(r'hostname\s*=\s*[^\n]*', _append_mitm_hosts, content, flags=re.IGNORECASE)
    mitm_applied = all(host.lower() in content.lower() for host in MITM_HOSTS)

    with open(path, 'w', encoding='utf-8', newline='') as f:
        f.write(content)

    item["inject"] = {
        "upstream_rule_count": upstream_rule_count,
        "removed_upstream_count": removed_upstream_count,
        "inject_ok": inject_ok,
        "inject_failed": inject_failed,
        "anchor_matched": anchor_matched,
        "pre_dedup_rule_count": pre_dedup_rule_count,
        "post_dedup_rule_count": post_dedup_rule_count,
        "removed_duplicates": removed_duplicates,
        "mitm_applied": mitm_applied,
        "size": os.path.getsize(path),
    }
    return item


# ==========================================
# 3. 通知内容组装
# ==========================================
STATUS_TEXT = {
    "success": "✅ 成功",
    "degraded": "⚠️ 降级（沿用本地副本）",
    "failed": "❌ 失败",
}


def describe_fetch(item):
    lines = [f"- **{item['path']}**（{item['target']['label']}）：{STATUS_TEXT[item['status']]}"]
    if item["status"] in ("success", "degraded"):
        lines.append(f"  - 规则条目：**{item['rule_count']:,} 条**；文件大小：{item['size']:,} 字节")
    lines.append(f"  - 拉取尝试：{item['attempts']} 次；耗时：{item['duration']:.2f} 秒")
    if item["reason"]:
        lines.append(f"  - 失败原因：{item['reason']}")
    if item["note"]:
        lines.append(f"  - 处理方式：{item['note']}")
    lines.append(f"  - 上游来源：{item['url']}")
    return lines


def describe_injection(item):
    if "inject" not in item:
        return [f"- **{item['path']}**：未执行注入（文件不可用）"]
    s = item["inject"]
    anchor_text = "✅ 精确命中" if s["anchor_matched"] else "⚠️ 未命中，已使用兜底插入"
    lines = [
        f"- **{item['path']}**：注入成功 **{s['inject_ok']} 条**，失败 **{len(s['inject_failed'])} 条**",
        f"  - 注入锚点：{anchor_text}",
        f"  - 上游原始条目：**{s['upstream_rule_count']:,} 条**；精准剔除：**{s['removed_upstream_count']} 条**",
        f"  - 原始条目：**{s['pre_dedup_rule_count']:,} 条** → 去重后 **{s['post_dedup_rule_count']:,} 条**（删除 {s['removed_duplicates']:,} 条）",
        f"  - MITM hostname 追加：{'✅ 已追加' if s['mitm_applied'] else '⚠️ 未匹配到 hostname 行'}",
    ]
    if s["inject_failed"]:
        lines.append("  - 注入失败明细：")
        lines.extend(f"    - {rule}" for rule in s["inject_failed"])
    return lines


SYNC_STATUS_TEXT = {
    "success": "✅ 成功",
    "degraded": "⚠️ 降级（沿用本地副本）",
    "failed": "❌ 失败（无可用副本）",
}


def describe_sync(item):
    """同步类文件的单行摘要。"""
    line = f"- **{item['path']}**（{item['target']['label']}）：{SYNC_STATUS_TEXT[item['status']]}"
    if item["status"] != "failed":
        line += f"，{item['size']:,} 字节"
    if item["reason"]:
        line += f"；{item['reason']}"
    return [line]


def build_report(results):
    injected = [item for item in results if item["target"]["inject"]]
    mirrored = [item for item in results if not item["target"]["inject"]]

    fetch_lines = []
    inject_lines = []
    for item in injected:
        fetch_lines.extend(describe_fetch(item))
        inject_lines.extend(describe_injection(item))

    sync_lines = []
    for item in mirrored:
        sync_lines.extend(describe_sync(item))

    output_lines = []
    for item in injected:
        if "inject" in item:
            output_lines.append(f"- {os.path.abspath(item['path'])}：**{item['inject']['size']:,} 字节**")

    ready_count = sum(1 for item in results if item["status"] != "failed")
    coverage = (
        f"{ready_count}/{len(CONFIG_TARGETS)} 个配置文件就绪"
        f"（注入 {len(injected)} 个 + 同步 {len(mirrored)} 个）"
    )

    return "\n".join([
        f"**🕒 构建时间**：{BUILD_TIME}（北京时间）",
        "",
        "**📥 一、注入文件的上游拉取与校验**",
        *fetch_lines,
        "",
        "**🧩 二、规则注入结果**",
        *inject_lines,
        "",
        "**🔄 三、其余配置文件同步**",
        *sync_lines,
        f"- 完整性核对：**{coverage}**",
        "",
        "**📦 四、构建产物与耗时**",
        *output_lines,
        f"- 脚本总耗时：**{time.perf_counter() - START_TIME:.2f} 秒**",
        f"- 脚本版本：v{VERSION}",
    ])


def send_failure_report(results, pending_names):
    """必需文件拉取失败时的失败通知。"""
    fetch_lines = []
    for item in results:
        if item["target"]["inject"]:
            fetch_lines.extend(describe_fetch(item))
        else:
            fetch_lines.extend(describe_sync(item))
    for name in pending_names:
        fetch_lines.append(f"- **{name}**：未执行（前序文件失败，流程已中止）")

    desp = "\n".join([
        f"**🕒 构建时间**：{BUILD_TIME}（北京时间）",
        "",
        "**📥 一、上游资源拉取与校验**",
        *fetch_lines,
        "",
        "**🧩 二、规则注入结果**",
        "- 注入成功：**0 条**",
        "- 注入失败：**未执行**",
        "- 说明：必需的上游配置文件不可用，注入流程已中止。",
        "",
        "**📦 三、构建产物与耗时**",
        f"- 脚本总耗时：**{time.perf_counter() - START_TIME:.2f} 秒**",
        "- 输出文件：未生成",
        f"- 脚本版本：v{VERSION}",
    ])
    send_pushdeer(f"❌ Shadowrocket 规则同步失败 (v{VERSION}) · {BUILD_TIME}", desp)


# ==========================================
# 4. 主流程：逐文件拉取 → 校验 →（可选）注入
# ==========================================
results = []
for index, target in enumerate(CONFIG_TARGETS):
    if index > 0 and DOWNLOAD_INTERVAL_SECONDS > 0:
        time.sleep(DOWNLOAD_INTERVAL_SECONDS)

    item = sync_target(target)
    results.append(item)

    if item["status"] == "failed" and target["required"]:
        pending = [t["name"] for t in CONFIG_TARGETS[index + 1:]]
        send_failure_report(results, pending)
        sys.exit(1)

for item in results:
    if item["status"] == "failed" or not item["target"]["inject"]:
        continue
    inject_into(item)
    s = item["inject"]
    print(
        f"版本 {VERSION}: {item['path']} 注入完成（成功 {s['inject_ok']} 条 / 失败 {len(s['inject_failed'])} 条，"
        f"删除重复 {s['removed_duplicates']} 条）。"
    )

# ==========================================
# 5. 汇总构建结果并发送 PushDeer 通知
# ==========================================
inject_failed_total = sum(len(item["inject"]["inject_failed"]) for item in results if "inject" in item)
has_degraded = any(item["status"] == "degraded" for item in results)
has_failed = any(item["status"] == "failed" for item in results)
overall_ok = not inject_failed_total and not has_degraded and not has_failed

desp = build_report(results)
title_prefix = "✅ Shadowrocket 规则同步成功" if overall_ok else "⚠️ Shadowrocket 规则同步存在异常"
send_pushdeer(f"{title_prefix} (v{VERSION}) · {BUILD_TIME}", desp)
