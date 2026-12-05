#!/usr/bin/env python3
"""验收：确认某个技能是否真的进了 DSH 会话的技能目录。

插件"装上了"和技能"注册上了"是两件事。插件被加载、apply() 被调用、register()
被调用，都可能发生了而技能仍然不在模型看到的清单里。唯一可靠的判据是 DSH 写进
会话日志的 <available_skills> 注入块——那是模型当时真正收到的上下文。

用法（默认扫 DSH 默认会话根，取最近 3 个会话）：

    python tools/check_skill_registration.py
    python tools/check_skill_registration.py --skill graphlint --since-minutes 30
    python tools/check_skill_registration.py --sessions-root "$DSH_HOME/sessions"

注意：同一会话里 DSH 可能在多轮之间重发目录（目录变化时会带一句
"available skill catalog changed"）。本脚本取**最后一个**注入块，因为那才是当前
状态；只看第一块会读到会话开头那份过期清单。

退出码：0 = 最近一个会话看得到该技能；2 = 看不到；1 = 没有可读会话。
DSH 原生日志是 session.v4.jsonl.zstd，需要 pip install zstandard。
"""
import argparse
import datetime
import json
import os
import re
import sys

SKILL_NAME = "dsh-agent-behavior-analyst"
BULLET = re.compile(r"- `([^`]+)`")


def default_sessions_root():
    home = os.environ.get("DSH_HOME")
    if home:
        return os.path.join(home, "sessions")
    return os.path.join(os.path.expanduser("~"), ".dsh", "sessions")


def read_text(path):
    with open(path, "rb") as handle:
        raw = handle.read()
    if path.endswith(".zstd"):
        try:
            import zstandard  # noqa: PLC0415
        except ImportError:
            raise SystemExit("缺 zstandard，无法解压 .zstd：pip install zstandard")
        return zstandard.ZstdDecompressor().stream_reader(raw).read().decode("utf-8", "replace")
    return raw.decode("utf-8", "replace")


def last_catalog(path):
    """返回该会话里最后一个 available_skills 块里的技能名列表。"""
    text = read_text(path)
    found = []
    for line in text.splitlines():
        line = line.strip()
        if not line or "available_skills" not in line:
            continue
        try:
            event = json.loads(line)
        except ValueError:
            continue
        dumped = json.dumps(event, ensure_ascii=False)
        index = dumped.find("available_skills")
        if index < 0:
            continue
        names = BULLET.findall(dumped[index:])
        if names:
            found.append(names)
    return found[-1] if found else None


def collect(root, since_minutes, limit):
    cutoff = datetime.datetime.now() - datetime.timedelta(minutes=since_minutes)
    rows = []
    for base, _dirs, files in os.walk(root):
        for name in files:
            if not name.startswith("session.v4.jsonl"):
                continue
            path = os.path.join(base, name)
            stamp = datetime.datetime.fromtimestamp(os.path.getmtime(path))
            if stamp >= cutoff:
                rows.append((stamp, path))
    rows.sort(reverse=True)
    return rows[:limit]


def main():
    parser = argparse.ArgumentParser(description="确认技能是否进入了 DSH 会话的技能目录")
    parser.add_argument("--skill", default=SKILL_NAME)
    parser.add_argument("--sessions-root", default=default_sessions_root())
    parser.add_argument("--since-minutes", type=int, default=120)
    parser.add_argument("--limit", type=int, default=3)
    args = parser.parse_args()

    if not os.path.isdir(args.sessions_root):
        print("会话根不存在：%s" % args.sessions_root)
        return 1
    rows = collect(args.sessions_root, args.since_minutes, args.limit)
    if not rows:
        print("最近 %d 分钟内没有会话日志被写入——先在 DSH 里发一句话再验。" % args.since_minutes)
        return 1

    newest_ok = False
    for order, (stamp, path) in enumerate(rows):
        session = os.path.basename(os.path.dirname(path))
        workspace = os.path.basename(os.path.dirname(os.path.dirname(path)))
        print("=" * 72)
        print("会话 %s" % session)
        print("工作区 %s" % workspace)
        print("最后写入 %s" % stamp.strftime("%Y-%m-%d %H:%M:%S"))
        names = last_catalog(path)
        if names is None:
            print("  结果：日志里没有可解析的技能目录注入块")
            continue
        hit = args.skill in names
        print("  技能数 %d · 含 %s：%s" % (len(names), args.skill, "是" if hit else "否"))
        if not hit:
            print("  清单：%s" % ", ".join(names))
        if order == 0:
            newest_ok = hit

    print("=" * 72)
    print("判定：%s" % ("通过——技能已在会话上下文中" if newest_ok else "未通过——最近一个会话看不到该技能"))
    return 0 if newest_ok else 2


if __name__ == "__main__":
    sys.exit(main())