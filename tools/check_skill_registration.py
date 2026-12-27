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
"available skill catalog changed"）。本脚本不只看会话文件的 mtime，而是检查
<available_skills> 注入块所在事件的 time（早于 --since-minutes 阈值的不算数），
在合格块里取**最后一个**，并输出其 L 行号与事件时间。

退出码：0 = 最近一个会话在阈值内有合格块且看得到该技能；
        2 = 无晚于阈值的 available_skills 块，或合格块里看不到该技能；
        1 = 会话根不存在或时间窗口内没有任何会话日志。
DSH 原生日志是 session.v4.jsonl.zstd，需要 pip install zstandard。
"""
import argparse
import datetime
import io
import json
import os
import re
import sys

SKILL_NAME = "dsh-agent-behavior-analyst"
BULLET = re.compile(r"- `([^`]+)`")
MAX_READ_BYTES = 512 * 1024 * 1024
MAX_ZSTD_WINDOW_BYTES = 64 * 1024 * 1024
_ISO_TS_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})"
    r"(?:\.(\d+))?"
    r"(Z|z|[+-]\d{2}:?\d{2})?$"
)

_SCRIPTS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "skills", "dsh-agent-behavior-analyst", "scripts",
)
if os.path.isdir(_SCRIPTS_DIR) and _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

try:
    from scanlib import reader as _scan_reader  # noqa: E402
except ImportError:
    _scan_reader = None


def default_sessions_root():
    home = os.environ.get("DSH_HOME")
    if home:
        return os.path.join(home, "sessions")
    return os.path.join(os.path.expanduser("~"), ".dsh", "sessions")


def _open_session_stream(path):
    """Yield lines from a plain or multi-frame .zstd/.zst session file with byte limits."""
    if _scan_reader is not None:
        with _scan_reader.open_text(str(path)) as (handle, _meta):
            yield from handle
        return
    with open(path, "rb") as handle:
        raw = handle.read(MAX_READ_BYTES + 1)
    if len(raw) > MAX_READ_BYTES:
        raise SystemExit("会话日志超过大小上限（%d MB）" % (MAX_READ_BYTES // (1 << 20)))
    if path.endswith((".zstd", ".zst")):
        try:
            import zstandard  # noqa: PLC0415
        except ImportError:
            raise SystemExit("缺 zstandard，无法解压 .zstd：pip install zstandard")
        dctx = zstandard.ZstdDecompressor(max_window_size=MAX_ZSTD_WINDOW_BYTES)
        with dctx.stream_reader(io.BytesIO(raw), read_across_frames=True, closefd=False) as stream:
            data = stream.read(MAX_READ_BYTES + 1)
        if len(data) > MAX_READ_BYTES:
            raise SystemExit("解压后超过大小上限（%d MB）" % (MAX_READ_BYTES // (1 << 20)))
        text = data.decode("utf-8", "replace")
    else:
        text = raw.decode("utf-8", "replace")
    yield from text.splitlines(True)


def read_text(path):
    return "".join(_open_session_stream(path))


def parse_event_time(event):
    """从事件中解析本地 naive datetime；支持 ms/s 时间戳与含纳秒的 ISO-8601 字符串。"""
    raw = event.get("time")
    if raw is None:
        raw = event.get("timestamp")
    if raw is None:
        return None
    if isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        ts = float(raw)
        if ts >= 1e11:
            ts /= 1000.0
        try:
            return datetime.datetime.fromtimestamp(ts)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        if text.isdigit():
            return parse_event_time({"time": int(text)})
        match = _ISO_TS_RE.match(text)
        if match:
            date_part, time_part, frac, tz = match.groups()
            frac_norm = ("." + frac[:6].ljust(6, "0")) if frac else ""
            if tz in ("Z", "z"):
                tz_norm = "+00:00"
            elif tz and ":" not in tz:
                tz_norm = tz[:3] + ":" + tz[3:]
            else:
                tz_norm = tz or ""
            text = f"{date_part}T{time_part}{frac_norm}{tz_norm}"
        try:
            dt = datetime.datetime.fromisoformat(text)
        except ValueError:
            return None
        if dt.tzinfo is not None:
            dt = dt.astimezone().replace(tzinfo=None)
        return dt
    return None


def fmt_time(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S") if dt is not None else "缺失"


def _extract_user_text(event):
    """提取 user/message (role=user) 的纯文本正文；非真实用户注入事件返回 None。"""
    if event.get("type") != "user/message":
        return None
    data = event.get("data")
    if not isinstance(data, dict) or data.get("role") != "user":
        return None
    content = data.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
            elif isinstance(item, str):
                parts.append(item)
        return "\n".join(parts)
    return None


def _extract_skills_from_tag(text):
    """仅从 <available_skills>...</available_skills> 标签区间提取技能名。"""
    start = text.find("<available_skills>")
    if start < 0:
        return []
    end = text.find("</available_skills>", start)
    segment = text[start:end] if end >= 0 else text[start:]
    return BULLET.findall(segment)


def scan_catalog_blocks(path):
    """区分真实注入块（user/message + <available_skills>）与其它事件的引用块。"""
    injections = []
    references = []
    for lineno, raw_line in enumerate(_open_session_stream(path), 1):
        line = raw_line.strip()
        if not line or "available_skills" not in line:
            continue
        try:
            event = json.loads(line)
        except ValueError:
            continue
        ev_time = parse_event_time(event)
        user_text = _extract_user_text(event)
        if user_text is not None and "<available_skills>" in user_text:
            names = _extract_skills_from_tag(user_text)
            if names:
                injections.append({
                    "line": lineno,
                    "seq": event.get("seq"),
                    "time": ev_time,
                    "names": names,
                    "event_type": event.get("type"),
                })
                continue
        dumped = json.dumps(event, ensure_ascii=False)
        index = dumped.find("available_skills")
        if index < 0:
            continue
        names = BULLET.findall(dumped[index:])
        if names:
            references.append({
                "line": lineno,
                "seq": event.get("seq"),
                "time": ev_time,
                "names": names,
                "event_type": event.get("type"),
            })
    return injections, references


def catalog_blocks(path):
    """返回会话里所有真实注入的 available_skills 块（排除工具结果等引用块）。"""
    injections, _references = scan_catalog_blocks(path)
    return injections


def last_catalog(path, cutoff=None):
    """返回该会话里最后一个合格的真实注入 available_skills 块；无合格块时返回 None。

    cutoff 为 None 时退化为返回最后一个真实注入块（保持无阈值调用兼容）。
    """
    blocks = catalog_blocks(path)
    if not blocks:
        return None
    if cutoff is None:
        return blocks[-1]
    eligible = [b for b in blocks if b["time"] is not None and b["time"] >= cutoff]
    return eligible[-1] if eligible else None


def collect(root, since_minutes, limit, now=None):
    now = now or datetime.datetime.now()
    cutoff = now - datetime.timedelta(minutes=since_minutes)
    rows = []
    for base, _dirs, files in os.walk(root):
        for name in files:
            if not name.startswith("session.v4.jsonl"):
                continue
            path = os.path.join(base, name)
            try:
                stamp = datetime.datetime.fromtimestamp(os.path.getmtime(path))
            except OSError:
                continue
            if stamp >= cutoff:
                rows.append((stamp, path))
    rows.sort(reverse=True)
    return rows[:limit]


def main(argv=None, now=None):
    parser = argparse.ArgumentParser(description="确认技能是否进入了 DSH 会话的技能目录")
    parser.add_argument("--skill", default=SKILL_NAME)
    parser.add_argument("--sessions-root", default=default_sessions_root())
    parser.add_argument("--since-minutes", type=int, default=120)
    parser.add_argument("--limit", type=int, default=3)
    args = parser.parse_args(argv)

    now = now or datetime.datetime.now()
    cutoff = now - datetime.timedelta(minutes=args.since_minutes)

    if not os.path.isdir(args.sessions_root):
        print("会话根不存在：%s" % args.sessions_root)
        return 1
    rows = collect(args.sessions_root, args.since_minutes, args.limit, now=now)
    if not rows:
        print("最近 %d 分钟内没有会话日志被写入——先在 DSH 里发一句话再验。" % args.since_minutes)
        return 1

    newest_ok = False
    newest_block = None
    newest_has_any_injection = False
    newest_has_eligible = False
    newest_ref_hit = None
    for order, (stamp, path) in enumerate(rows):
        session = os.path.basename(os.path.dirname(path))
        workspace = os.path.basename(os.path.dirname(os.path.dirname(path)))
        print("=" * 72)
        print("会话 %s" % session)
        print("工作区 %s" % workspace)
        print("最后写入 %s" % fmt_time(stamp))
        try:
            injections, references = scan_catalog_blocks(path)
        except (_scan_reader.ReaderError, OSError) as exc:
            print("  结果：无法读取会话日志（%s）" % exc)
            continue
        ref_hits = [r for r in references if args.skill in r["names"]]
        last_ref_hit = ref_hits[-1] if ref_hits else None

        if order == 0:
            newest_has_any_injection = bool(injections)
            newest_ref_hit = last_ref_hit

        if not injections:
            print("  结果：未找到注入块（user/message 中无 <available_skills>）")
            if last_ref_hit is not None:
                print(
                    "  提示：仅在工具结果引用中命中（L%d · %s · %s），不计为注入"
                    % (last_ref_hit["line"], fmt_time(last_ref_hit["time"]), last_ref_hit.get("event_type") or "unknown")
                )
            continue

        eligible = [b for b in injections if b["time"] is not None and b["time"] >= cutoff]
        if not eligible:
            latest = injections[-1]
            print(
                "  结果：最后注入块 L%d（事件时间 %s）早于阈值 %s，不计入"
                % (latest["line"], fmt_time(latest["time"]), fmt_time(cutoff))
            )
            if last_ref_hit is not None:
                print(
                    "  提示：仅在工具结果引用中命中（L%d · %s · %s），不计为注入"
                    % (last_ref_hit["line"], fmt_time(last_ref_hit["time"]), last_ref_hit.get("event_type") or "unknown")
                )
            continue

        block = eligible[-1]
        names = block["names"]
        hit = args.skill in names
        print(
            "  块位置 L%d · 事件时间 %s · 注入块技能数 %d · 含 %s：%s"
            % (block["line"], fmt_time(block["time"]), len(names), args.skill, "是" if hit else "否")
        )
        if not hit:
            print("  清单：%s" % ", ".join(names))
            if last_ref_hit is not None:
                print(
                    "  提示：仅在工具结果引用中命中（L%d · %s · %s），不计为注入"
                    % (last_ref_hit["line"], fmt_time(last_ref_hit["time"]), last_ref_hit.get("event_type") or "unknown")
                )
        if order == 0:
            newest_has_eligible = True
            newest_block = block
            newest_ok = hit

    print("=" * 72)
    if newest_ok and newest_block is not None:
        print(
            "判定：通过——技能已在会话上下文中（L%d · %s）"
            % (newest_block["line"], fmt_time(newest_block["time"]))
        )
        return 0
    if not newest_has_any_injection:
        if newest_ref_hit is not None:
            print("判定：未通过——未找到注入块（仅在工具结果引用中命中，不计为注入）")
        else:
            print("判定：未通过——未找到注入块")
        return 2
    if not newest_has_eligible:
        print("判定：未通过——最近 %d 分钟内无晚于阈值的 available_skills 块" % args.since_minutes)
        return 2
    if newest_ref_hit is not None:
        print(
            "判定：未通过——最近一个会话看不到该技能（L%d · %s；仅在工具结果引用中命中，不计为注入）"
            % (newest_block["line"], fmt_time(newest_block["time"]))
        )
        return 2
    print(
        "判定：未通过——最近一个会话看不到该技能（L%d · %s）"
        % (newest_block["line"], fmt_time(newest_block["time"]))
    )
    return 2


if __name__ == "__main__":
    sys.exit(main())
