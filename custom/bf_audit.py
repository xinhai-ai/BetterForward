#!/usr/bin/env python3
"""
BetterForward 拦截与验证审计查询工具

数据来源：
  1. 持久化审计日志：/home/betterforward/data/audit.jsonl（不随容器重建丢失）
  2. SQLite 实时状态：/home/betterforward/data/storage.db（验证状态、封禁、话题、管理员回复）
  3. 当前容器日志：docker logs betterforward-betterforward-1（补充早期或未落盘事件）
"""

import argparse
from datetime import datetime, timedelta, timezone
import json
import os
import re
import sqlite3
import subprocess
import sys
from typing import Any, Optional

CST = timezone(timedelta(hours=8))
DEFAULT_DB = "/home/betterforward/data/storage.db"
DEFAULT_AUDIT = "/home/betterforward/data/audit.jsonl"
DEFAULT_CONTAINER = "betterforward-betterforward-1"

ACTION_LABELS = {
    "blocked_captcha": "验证码拦截",
    "blocked_ban": "封禁拦截",
    "blocked_permission": "权限拦截",
    "keyword_spam": "关键词拦截",
    "jev_spam": "Jev语义拦截",
    "jev_ham": "Jev放行",
    "jev_error_pass": "Jev异常放行",
    "tguard_passed": "通过TGuard验证",
    "forwarded": "正常转发",
}

BLOCKED_ACTIONS = {
    "blocked_captcha",
    "blocked_ban",
    "blocked_permission",
    "keyword_spam",
    "jev_spam",
}


def fmt_ts(ts: Optional[float]) -> str:
    if not ts:
        return "-"
    try:
        return datetime.fromtimestamp(float(ts), tz=CST).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return "-"


def parse_utc_str(s: Optional[str]) -> Optional[float]:
    if not s:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            dt = datetime.strptime(s[:19], fmt).replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            continue
    return None


def load_db_state(db_path: str) -> dict[str, Any]:
    state: dict[str, Any] = {
        "settings": {},
        "verified": {},
        "blocked": {},
        "topics": {},
        "stats": {},
        "admin_replies": {},
        "incoming_counts": {},
    }
    if not os.path.exists(db_path):
        return state

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    cur = conn.cursor()

    for k, v in cur.execute("SELECT key, value FROM settings"):
        state["settings"][k] = v

    for uid, v_at in cur.execute("SELECT user_id, verified_at FROM verified_users"):
        state["verified"][int(uid)] = float(v_at or 0)

    for uid, uname, fn, ln, b_at in cur.execute(
        "SELECT user_id, username, first_name, last_name, blocked_at FROM blocked_users"
    ):
        state["blocked"][int(uid)] = {
            "username": uname,
            "name": " ".join(p for p in (fn, ln) if p).strip(),
            "blocked_at": parse_utc_str(b_at),
            "blocked_at_raw": b_at,
        }

    for uid, thread_id, note in cur.execute("SELECT user_id, thread_id, note FROM topics"):
        state["topics"][int(uid)] = {"thread_id": int(thread_id), "note": note}

    for thread_id, in_group, cnt in cur.execute(
        "SELECT topic_id, in_group, COUNT(*) FROM messages GROUP BY topic_id, in_group"
    ):
        if in_group:
            state["admin_replies"][int(thread_id)] = int(cnt)
        else:
            state["incoming_counts"][int(thread_id)] = int(cnt)

    for uid, fs, ls, cnt, lang in cur.execute(
        "SELECT user_id, first_seen, last_seen, message_count, language FROM user_stats"
    ):
        state["stats"][int(uid)] = {
            "first_seen": float(fs) if fs else None,
            "last_seen": float(ls) if ls else None,
            "message_count": int(cnt or 0),
            "language": lang,
        }

    conn.close()
    return state


def get_user_summary(db: dict[str, Any], user_id: int) -> dict[str, Any]:
    now = datetime.now(tz=timezone.utc).timestamp()
    try:
        v_days = int(db["settings"].get("captcha_verification_days") or 0)
    except ValueError:
        v_days = 0

    verified_at = db["verified"].get(user_id)
    verified_active = False
    verified_expired = False
    if verified_at is not None:
        if v_days > 0 and verified_at > 0 and (now - verified_at) > v_days * 86400:
            verified_expired = True
        else:
            verified_active = True

    blocked_info = db["blocked"].get(user_id)
    topic_info = db["topics"].get(user_id)
    thread_id = topic_info["thread_id"] if topic_info else None
    admin_replies = db["admin_replies"].get(thread_id, 0) if thread_id is not None else 0
    stat = db["stats"].get(user_id, {})

    return {
        "user_id": user_id,
        "verified": verified_active,
        "verified_expired": verified_expired,
        "verified_at": verified_at,
        "blocked": blocked_info is not None,
        "blocked_at": blocked_info["blocked_at"] if blocked_info else None,
        "username": (blocked_info or {}).get("username"),
        "name": (blocked_info or {}).get("name"),
        "thread_id": thread_id,
        "admin_replies": admin_replies,
        "trusted": thread_id is not None and admin_replies > 0,
        "message_count": stat.get("message_count", 0),
        "language": stat.get("language"),
        "last_seen": stat.get("last_seen"),
    }


def load_audit_jsonl(path: str) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    if not os.path.exists(path):
        return events
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                obj["source"] = "audit"
                events.append(obj)
            except json.JSONDecodeError:
                continue
    return events


def load_docker_logs(container: str) -> list[dict[str, Any]]:
    try:
        raw = subprocess.check_output(
            ["docker", "logs", container],
            stderr=subprocess.STDOUT,
            timeout=10,
        ).decode("utf-8", errors="replace")
    except Exception:
        return []

    entries = re.split(r"(?=\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \[)", raw)
    events: list[dict[str, Any]] = []
    last_msg: dict[int, tuple[str, str]] = {}

    for chunk in entries:
        m = re.match(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) \[(\w+)\] (.*)", chunk, re.S)
        if not m:
            continue
        ts = parse_utc_str(m.group(1))
        if ts is None:
            continue
        body = m.group(3).strip()

        m_recv = re.match(r"收到来自(\d+)的消息，内容：(.*)，类型：(\S+)", body, re.S)
        if m_recv:
            uid = int(m_recv.group(1))
            content = m_recv.group(2).strip()
            mtype = m_recv.group(3)
            last_msg[uid] = (mtype, "" if content == "None" else content.replace("\n", " ")[:300])
            continue

        m_done = re.search(r"用户(\d+)的消息处理完成，耗时 ([\d.]+)毫秒", body)
        if m_done:
            uid = int(m_done.group(1))
            mtype, preview = last_msg.get(uid, ("unknown", ""))
            events.append({
                "ts": ts,
                "action": "forwarded",
                "user_id": uid,
                "content_type": mtype,
                "preview": preview,
                "latency_ms": float(m_done.group(2)),
                "verified": True,
                "source": "docker",
            })
            continue

        # JevGuard captcha log (new format with type & preview)
        m_jcap = re.search(
            r"\[JevGuard\] 用户 (\d+) 消息被验证码拦截 \(类型: ([^,]+), 内容: (.*?), [\d.]+ms\)",
            body,
        )
        if m_jcap:
            uid = int(m_jcap.group(1))
            preview = m_jcap.group(3).strip()
            events.append({
                "ts": ts,
                "action": "blocked_captcha",
                "user_id": uid,
                "content_type": m_jcap.group(2).strip(),
                "preview": "" if preview == "None" else preview,
                "verified": False,
                "source": "docker",
            })
            continue

        # Older JevGuard / native BetterForward captcha log
        m_cap = re.search(r"用户\s*(\d+)\s*(?:的)?消息被验证码拦截", body)
        if m_cap:
            uid = int(m_cap.group(1))
            mtype, preview = last_msg.get(uid, ("unknown", ""))
            events.append({
                "ts": ts,
                "action": "blocked_captcha",
                "user_id": uid,
                "content_type": mtype,
                "preview": preview,
                "verified": False,
                "source": "docker",
            })
            continue

        m_perm = re.search(r"用户\s*(\d+)\s*(?:的)?消息被权限拦截[:：\s]*(.*)", body)
        if m_perm:
            uid = int(m_perm.group(1))
            mtype, preview = last_msg.get(uid, ("unknown", ""))
            events.append({
                "ts": ts,
                "action": "blocked_permission",
                "user_id": uid,
                "content_type": mtype,
                "preview": preview,
                "detail": m_perm.group(2).strip(),
                "verified": True,
                "source": "docker",
            })
            continue

        m_jspam = re.search(
            r"\[JevGuard\] 拦截新用户 (\d+) 的 (\d+) 条广告消息 \(model=([^,]+), confidence=([\d.]+)%, latency=([\d.]+)ms\)",
            body,
        )
        if m_jspam:
            uid = int(m_jspam.group(1))
            mtype, preview = last_msg.get(uid, ("text", ""))
            events.append({
                "ts": ts,
                "action": "jev_spam",
                "user_id": uid,
                "window_count": int(m_jspam.group(2)),
                "model": m_jspam.group(3),
                "score": float(m_jspam.group(4)) / 100.0,
                "latency_ms": float(m_jspam.group(5)),
                "content_type": mtype,
                "preview": preview,
                "verified": True,
                "source": "docker",
            })
            continue

        m_jham = re.search(
            r"\[JevGuard\] 放行新用户 (\d+) 的 (\d+) 条消息 \(model=([^,]+), spam_score=([\d.]+)%, latency=([\d.]+)ms\)",
            body,
        )
        if m_jham:
            uid = int(m_jham.group(1))
            mtype, preview = last_msg.get(uid, ("text", ""))
            events.append({
                "ts": ts,
                "action": "jev_ham",
                "user_id": uid,
                "window_count": int(m_jham.group(2)),
                "model": m_jham.group(3),
                "score": float(m_jham.group(4)) / 100.0,
                "latency_ms": float(m_jham.group(5)),
                "content_type": mtype,
                "preview": preview,
                "verified": True,
                "source": "docker",
            })
            continue

        m_tgok = re.search(r"用户(\d+)已完成TGuard验证", body)
        if m_tgok:
            uid = int(m_tgok.group(1))
            events.append({
                "ts": ts,
                "action": "tguard_passed",
                "user_id": uid,
                "content_type": "-",
                "preview": "完成 TGuard 双重验证",
                "verified": True,
                "source": "docker",
            })
            continue

    return events


def merge_events(audit_events: list[dict], docker_events: list[dict]) -> list[dict]:
    """Merge persistent audit.jsonl with docker logs, deduplicating identical events within 2s."""
    merged = list(audit_events)
    for de in docker_events:
        dup = False
        for ae in audit_events:
            if (
                ae.get("user_id") == de.get("user_id")
                and ae.get("action") == de.get("action")
                and abs(float(ae.get("ts", 0)) - float(de.get("ts", 0))) <= 2.5
            ):
                dup = True
                break
        if not dup:
            merged.append(de)
    merged.sort(key=lambda x: float(x.get("ts", 0)))
    return merged


def format_verify_badge(u: dict[str, Any]) -> str:
    if u["blocked"]:
        return "🚫已封禁"
    if u["verified"]:
        if u["trusted"]:
            return "✅已过验/可信"
        return "✅已过验"
    if u["verified_expired"]:
        return "⏳验证已过期"
    return "❌未通过"


def format_action(ev: dict[str, Any]) -> str:
    act = ev.get("action", "unknown")
    label = ACTION_LABELS.get(act, act)
    extras = []
    if ev.get("score") is not None:
        extras.append(f"{float(ev['score']) * 100:.1f}%")
    if ev.get("window_count"):
        extras.append(f"{ev['window_count']}条")
    if ev.get("detail"):
        extras.append(str(ev["detail"]))
    return f"{label}({', '.join(extras)})" if extras else label


def print_overview(db: dict[str, Any], events: list[dict[str, Any]]):
    captcha_raw = db["settings"].get("captcha", "{}")
    try:
        captcha_methods = json.loads(captcha_raw).get("methods", [])
    except Exception:
        captcha_methods = [captcha_raw]
    v_days = db["settings"].get("captcha_verification_days", "0")

    counts = {
        k: 0
        for k in (
            "blocked_captcha",
            "jev_spam",
            "keyword_spam",
            "blocked_permission",
            "blocked_ban",
            "jev_ham",
            "forwarded",
        )
    }
    for ev in events:
        a = ev.get("action")
        if a in counts:
            counts[a] += 1

    print("=" * 78)
    print(" BetterForward 防护与拦截审计面板")
    print("=" * 78)
    print(
        f" 当前验证方式: {','.join(captcha_methods) or '无'} | "
        f"验证有效期: {v_days} 天 | "
        f"已验证用户: {len(db['verified'])} | "
        f"已封禁: {len(db['blocked'])} | "
        f"话题数: {len(db['topics'])}"
    )
    print(
        f" 记录统计: 验证码拦截={counts['blocked_captcha']} | "
        f"Jev拦截={counts['jev_spam']} | "
        f"关键词拦截={counts['keyword_spam']} | "
        f"权限拦截={counts['blocked_permission']} | "
        f"封禁拦截={counts['blocked_ban']} | "
        f"Jev放行={counts['jev_ham']} | "
        f"正常转发={counts['forwarded']}"
    )
    print("-" * 78)


def print_events_table(events: list[dict[str, Any]], db: dict[str, Any], limit: int):
    shown = events[-limit:] if limit > 0 else events
    if not shown:
        print("（当前筛选条件下暂无记录）")
        return

    print(f"最近 {len(shown)} 条记录（北京时间，按时间升序）：\n")
    for ev in shown:
        uid = int(ev.get("user_id", 0))
        u = get_user_summary(db, uid)
        ts_str = fmt_ts(ev.get("ts"))
        mtype = ev.get("content_type") or "-"
        act_str = format_action(ev)
        v_badge = format_verify_badge(u)
        topic_str = f"话题#{u['thread_id']}" if u["thread_id"] else "无话题"
        lang = ev.get("language") or u.get("language") or "-"
        uname = ev.get("username") or u.get("username")
        user_disp = f"{uid} (@{uname})" if uname else str(uid)
        preview = (ev.get("preview") or "").strip() or "(无文本内容)"
        if len(preview) > 100:
            preview = preview[:100] + "..."

        print(f"[{ts_str}] 用户={user_disp} | 语言={lang} | 状态={v_badge} | {topic_str}")
        print(f"   动作={act_str} | 类型={mtype} | 内容={preview}")
        msgs = ev.get("messages")
        if isinstance(msgs, list) and len(msgs) > 1:
            for idx, m_text in enumerate(msgs, 1):
                print(f"      #{idx}: {m_text}")


def print_users_table(db: dict[str, Any], events: list[dict[str, Any]], limit: int):
    all_uids = set(db["verified"].keys()) | set(db["blocked"].keys()) | set(db["topics"].keys())
    for ev in events:
        if ev.get("user_id"):
            all_uids.add(int(ev["user_id"]))

    event_counts: dict[int, dict[str, int]] = {}
    last_ev_ts: dict[int, float] = {}
    for ev in events:
        uid = int(ev.get("user_id", 0))
        act = ev.get("action", "")
        event_counts.setdefault(uid, {})
        event_counts[uid][act] = event_counts[uid].get(act, 0) + 1
        last_ev_ts[uid] = max(last_ev_ts.get(uid, 0.0), float(ev.get("ts", 0)))

    rows = []
    for uid in all_uids:
        u = get_user_summary(db, uid)
        sort_key = max(
            u["verified_at"] or 0.0,
            u["blocked_at"] or 0.0,
            u["last_seen"] or 0.0,
            last_ev_ts.get(uid, 0.0),
        )
        rows.append((sort_key, u, event_counts.get(uid, {})))

    rows.sort(key=lambda x: x[0], reverse=True)
    if limit > 0:
        rows = rows[:limit]

    print(f"用户验证与状态总览（共 {len(all_uids)} 人，显示最近活跃前 {len(rows)} 人）：\n")
    print(f"{'用户ID':<12} {'验证/封禁状态':<14} {'验证时间':<20} {'话题':<8} {'回复':<4} {'语言':<8} {'拦截统计'}")
    print("-" * 92)
    for _, u, ec in rows:
        uid = u["user_id"]
        v_badge = format_verify_badge(u)
        v_time = fmt_ts(u["verified_at"]) if u["verified_at"] else "-"
        t_str = f"#{u['thread_id']}" if u["thread_id"] else "无"
        lang = u["language"] or "-"
        ec_parts = [f"{ACTION_LABELS.get(k, k)}×{v}" for k, v in ec.items()]
        ec_str = ", ".join(ec_parts) if ec_parts else "-"
        print(f"{uid:<12} {v_badge:<14} {v_time:<20} {t_str:<8} {u['admin_replies']:<4} {lang:<8} {ec_str}")


def print_single_user(uid: int, db: dict[str, Any], events: list[dict[str, Any]], limit: int):
    u = get_user_summary(db, uid)
    user_events = [ev for ev in events if int(ev.get("user_id", 0)) == uid]

    print("=" * 78)
    print(f" 用户详细档案: {uid}")
    print("=" * 78)
    print(f" 当前状态   : {format_verify_badge(u)}")
    print(f" 是否通过验证: {'是' if u['verified'] else '否'} (验证时间: {fmt_ts(u['verified_at'])})")
    print(f" 是否已封禁 : {'是' if u['blocked'] else '否'} (封禁时间: {fmt_ts(u['blocked_at'])})")
    print(f" 话题 ID    : {u['thread_id'] or '无'} | 管理员已回复: {u['admin_replies']} 条 | 累计消息: {u['message_count']} 条")
    print(f" 客户端语言 : {u['language'] or '-'} | 用户名: {('@' + u['username']) if u['username'] else '-'}")
    print("-" * 78)
    print_events_table(user_events, db, limit=limit)


def main():
    parser = argparse.ArgumentParser(
        description="查询 BetterForward 最近消息、被拦截记录、验证码状态、Jev 语义判定结果等"
    )
    parser.add_argument(
        "uid",
        nargs="?",
        type=int,
        default=None,
        help="快捷参数：直接传用户 ID 查看该用户的验证状态与最近消息（等价于 --user <ID>）",
    )
    parser.add_argument("-n", "--limit", type=int, default=30, help="显示最近 N 条记录 (默认 30，0 表示全部)")
    parser.add_argument("--hours", type=float, default=None, help="仅查看最近 N 小时内的记录")
    parser.add_argument("--days", type=float, default=None, help="仅查看最近 N 天内的记录")
    parser.add_argument(
        "--only",
        choices=["all", "blocked", "captcha", "jev", "spam", "passed", "forwarded"],
        default="all",
        help="过滤事件类型：all=全部, blocked=所有拦截(含验证码+Jev+关键词+权限+封禁), captcha=仅验证码拦截, jev=仅Jev判定, spam=仅语义/关键词广告拦截, passed=放行/过验/正常转发, forwarded=仅正常转发消息",
    )
    parser.add_argument("--user", type=int, default=None, help="查看指定用户 ID 的完整验证状态与最近消息")
    parser.add_argument("--users", action="store_true", help="查看所有用户是否通过验证、话题、封禁状态总览")
    parser.add_argument("--json", action="store_true", help="以 JSON 格式输出")
    parser.add_argument("--db", default=DEFAULT_DB, help=argparse.SUPPRESS)
    parser.add_argument("--audit", default=DEFAULT_AUDIT, help=argparse.SUPPRESS)
    parser.add_argument("--container", default=DEFAULT_CONTAINER, help=argparse.SUPPRESS)
    args = parser.parse_args()

    target_uid = args.user if args.user is not None else args.uid

    db = load_db_state(args.db)
    audit_events = load_audit_jsonl(args.audit)
    docker_events = load_docker_logs(args.container)
    events = merge_events(audit_events, docker_events)

    now = datetime.now(tz=timezone.utc).timestamp()
    cutoff = None
    if args.hours is not None:
        cutoff = now - args.hours * 3600
    elif args.days is not None:
        cutoff = now - args.days * 86400

    if cutoff is not None:
        events = [ev for ev in events if float(ev.get("ts", 0)) >= cutoff]

    if args.only == "blocked":
        events = [ev for ev in events if ev.get("action") in BLOCKED_ACTIONS]
    elif args.only == "captcha":
        events = [ev for ev in events if ev.get("action") == "blocked_captcha"]
    elif args.only == "jev":
        events = [ev for ev in events if ev.get("action") in ("jev_spam", "jev_ham", "jev_error_pass")]
    elif args.only == "spam":
        events = [ev for ev in events if ev.get("action") in ("jev_spam", "keyword_spam")]
    elif args.only == "passed":
        events = [ev for ev in events if ev.get("action") in ("jev_ham", "tguard_passed", "forwarded")]
    elif args.only == "forwarded":
        events = [ev for ev in events if ev.get("action") == "forwarded"]

    if args.json:
        if target_uid is not None:
            u_events = [ev for ev in events if int(ev.get("user_id", 0)) == target_uid]
            shown_u = u_events[-args.limit:] if args.limit > 0 else u_events
            out = {
                "user": get_user_summary(db, target_uid),
                "events": shown_u,
            }
        elif args.users:
            uids = sorted(
                set(db["verified"].keys()) | set(db["blocked"].keys()) | set(db["topics"].keys())
            )
            out = {"users": [get_user_summary(db, uid) for uid in uids]}
        else:
            shown = events[-args.limit:] if args.limit > 0 else events
            out = {
                "events": [
                    {**ev, "user_status": get_user_summary(db, int(ev.get("user_id", 0)))}
                    for ev in shown
                ]
            }
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return

    if target_uid is not None:
        print_single_user(target_uid, db, events, args.limit)
        return

    print_overview(db, events)
    if args.users:
        print_users_table(db, events, args.limit)
    else:
        print_events_table(events, db, args.limit)


if __name__ == "__main__":
    main()
