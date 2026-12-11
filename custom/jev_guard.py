"""Rolling-window semantic spam guard powered by TypeSafe AI Jev."""

from collections import OrderedDict
from dataclasses import dataclass
import json
import os
import threading
import time
from typing import Any, Callable, Optional

import httpx

DEFAULT_JEV_URL = "https://api.typesafe.ai/v1/systemone"
DEFAULT_JEV_MODEL = "jev-latest"
DEFAULT_THRESHOLD = 0.75
DEFAULT_WINDOW_SECONDS = 30.0
DEFAULT_WINDOW_MAX_SECONDS = 90.0
DEFAULT_CONTEXT_TTL_SECONDS = 600.0
DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_AUDIT_LOG_PATH = "./data/audit.jsonl"
MAX_HISTORY_USERS = 500
MAX_HISTORY_PER_USER = 20
MAX_TEXT_CHARS = 800

SPAM_INSTRUCTIONS = (
    "Determine whether these incoming Telegram private messages from a new/unknown user are unsolicited spam, "
    "advertising, promotional outreach, mass-DM solicitation, or scam. "
    "Spam includes: promoting Telegram search bots/channels/directories (e.g. 极搜, 海搜, 快搜, 中文搜索, 导航), "
    "mass-messaging or grey/black-market tools/services (e.g. 飞机群发器, 落地页, 博彩, 色站, 黄播, 修车, 代付, USDT/U pricing), "
    "pushing external @usernames or t.me links for promotion, unsolicited commercial/marketing pitches, or recruiting/investment scams. "
    "NOT spam: genuine personal greetings (e.g. just saying 你好/在吗 without promotional pitch), "
    "normal personal/technical questions (VPS, AI, software, blog, collaboration inquiries), or ordinary human conversation."
)


def _env_float(name: str, default: float, min_val: float = 0.0, max_val: float = 3600.0) -> float:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        val = float(raw.strip())
    except ValueError:
        return default
    return max(min_val, min(max_val, val))


def _extract_entities(text: Optional[str], entities: Any) -> tuple[list[str], list[str]]:
    links: list[str] = []
    mentions: list[str] = []
    if not entities:
        return links, mentions
    for ent in entities:
        etype = getattr(ent, "type", None)
        if etype == "text_link":
            url = getattr(ent, "url", None)
            if url:
                links.append(str(url))
        elif etype == "url" and text:
            offset = getattr(ent, "offset", 0)
            length = getattr(ent, "length", 0)
            if length > 0:
                links.append(text[offset:offset + length])
        elif etype == "mention" and text:
            offset = getattr(ent, "offset", 0)
            length = getattr(ent, "length", 0)
            if length > 0:
                mentions.append(text[offset:offset + length])
    return links, mentions


def serialize_message(message: Any, base_ts: float, received_at: float) -> dict:
    """Convert a Telegram message into a compact structured summary for Jev."""
    raw_text = getattr(message, "text", None)
    raw_caption = getattr(message, "caption", None)
    links1, mentions1 = _extract_entities(raw_text, getattr(message, "entities", None))
    links2, mentions2 = _extract_entities(raw_caption, getattr(message, "caption_entities", None))

    item: dict[str, Any] = {
        "offset_sec": round(max(0.0, received_at - base_ts), 1),
        "type": getattr(message, "content_type", "unknown") or "unknown",
    }
    if raw_text:
        item["text"] = raw_text[:MAX_TEXT_CHARS]
    if raw_caption:
        item["caption"] = raw_caption[:MAX_TEXT_CHARS]

    doc = getattr(message, "document", None)
    if doc and getattr(doc, "file_name", None):
        item["file_name"] = str(doc.file_name)[:200]

    links = list(dict.fromkeys(links1 + links2))
    mentions = list(dict.fromkeys(mentions1 + mentions2))
    if links:
        item["links"] = links[:10]
    if mentions:
        item["mentions"] = mentions[:10]

    if getattr(message, "forward_origin", None) or getattr(message, "forward_from_chat", None):
        item["is_forwarded"] = True

    return item


def serialize_user(user: Any) -> dict:
    if user is None:
        return {}
    info = {"id": getattr(user, "id", None)}
    for field in ("username", "first_name", "last_name", "language_code"):
        val = getattr(user, field, None)
        if val:
            info[field] = str(val)[:100]
    return info


class JevClient:
    """Minimal HTTP client for TypeSafe AI Jev /v1/systemone."""

    def __init__(
        self,
        api_key: str,
        api_url: str = DEFAULT_JEV_URL,
        model: str = DEFAULT_JEV_MODEL,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        instructions: str = SPAM_INSTRUCTIONS,
        http_post: Optional[Callable[..., Any]] = None,
    ):
        self.api_key = (api_key or "").strip()
        self.api_url = (api_url or DEFAULT_JEV_URL).strip()
        self.model = (model or DEFAULT_JEV_MODEL).strip()
        self.timeout = timeout
        self.instructions = instructions
        self._http_post = http_post

    @property
    def configured(self) -> bool:
        return bool(self.api_key)

    def classify(
        self,
        user_info: dict,
        messages: list[dict],
        prior_context: Optional[list[dict]] = None,
    ) -> Optional[dict]:
        """Return {'score': float, 'model': str, 'latency_ms': float} or None on error."""
        if not self.configured or not messages:
            return None

        state: dict[str, Any] = {
            "channel": "telegram_private_message_bot",
            "user_is_new_or_unreplied": True,
            "user": user_info,
            "window_messages": messages,
        }
        if prior_context:
            state["earlier_messages_in_rolling_window"] = prior_context

        payload = {
            "model": self.model,
            "state": state,
            "questions": {
                "is_spam": {
                    "type": "noul",
                    "instructions": self.instructions,
                }
            },
        }
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

        t0 = time.time()
        if self._http_post is not None:
            resp = self._http_post(self.api_url, headers=headers, json=payload, timeout=self.timeout)
        else:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.post(self.api_url, headers=headers, json=payload)

        latency_ms = (time.time() - t0) * 1000.0
        resp.raise_for_status()
        data = resp.json()

        noul = data.get("answers", {}).get("is_spam", {}).get("noul")
        if not isinstance(noul, (int, float)):
            raise ValueError(f"Unexpected Jev response format: {data}")

        return {
            "score": float(noul),
            "model": str(data.get("model") or self.model),
            "latency_ms": latency_ms,
        }


@dataclass
class BufferedMessage:
    received_at: float
    message: Any
    msg_text: Optional[str]
    msg_caption: Optional[str]


@dataclass
class UserBuffer:
    first_at: float
    generation: int
    items: list[BufferedMessage]
    timer: Optional[threading.Timer] = None


class RollingWindowJevGuard:
    """
    Buffers messages from new / un-replied users in a rolling time window (default 30s),
    evaluates the full batch (plus recent rolling context) via Jev, and either:
    - forwards approved messages through the normal BetterForward pipeline, or
    - diverts spam silently to BetterForward's spam topic without creating a user topic.
    """

    def __init__(
        self,
        handler: Any,
        original_handle_user_message: Callable,
        jev_client: JevClient,
        logger: Any,
        *,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        window_max_seconds: float = DEFAULT_WINDOW_MAX_SECONDS,
        context_ttl_seconds: float = DEFAULT_CONTEXT_TTL_SECONDS,
        spam_threshold: float = DEFAULT_THRESHOLD,
        auto_ban_threshold: float = 0.0,
        get_db_conn: Optional[Callable[[str], Any]] = None,
        is_blocked_fn: Optional[Callable[[Any, int], bool]] = None,
        audit_log_path: Optional[str] = DEFAULT_AUDIT_LOG_PATH,
    ):
        self.handler = handler
        self._original_handle_user_message = original_handle_user_message
        self.jev_client = jev_client
        self.logger = logger
        self.window_seconds = window_seconds
        self.window_max_seconds = max(window_seconds, window_max_seconds)
        self.context_ttl_seconds = context_ttl_seconds
        self.spam_threshold = spam_threshold
        self.auto_ban_threshold = auto_ban_threshold
        self._get_db_conn = get_db_conn
        self._is_blocked_fn = is_blocked_fn
        self.audit_log_path = audit_log_path

        self._lock = threading.RLock()
        self._audit_lock = threading.Lock()
        self._buffers: dict[int, UserBuffer] = {}
        self._recent_history: OrderedDict[int, list[tuple[float, dict]]] = OrderedDict()
        self._stopped = False

    def _message_preview(self, message: Any) -> str:
        text = getattr(message, "text", None) or getattr(message, "caption", None)
        if text:
            return str(text).replace("\n", " ").strip()[:300]
        doc = getattr(message, "document", None)
        if doc and getattr(doc, "file_name", None):
            return f"[file: {doc.file_name}]"
        return ""

    def _record_audit(
        self,
        action: str,
        user_id: int,
        *,
        user: Any = None,
        message: Any = None,
        items: Optional[list[BufferedMessage]] = None,
        verified: Optional[bool] = None,
        score: Optional[float] = None,
        model: Optional[str] = None,
        latency_ms: Optional[float] = None,
        detail: Optional[str] = None,
        extra: Optional[dict[str, Any]] = None,
    ):
        if not self.audit_log_path:
            return
        try:
            u = user or (getattr(message, "from_user", None) if message is not None else None)
            if u is None and items:
                u = getattr(items[0].message, "from_user", None)
            entry: dict[str, Any] = {
                "ts": time.time(),
                "action": action,
                "user_id": user_id,
            }
            if u is not None:
                if getattr(u, "username", None):
                    entry["username"] = u.username
                name = " ".join(
                    p for p in (getattr(u, "first_name", None), getattr(u, "last_name", None)) if p
                ).strip()
                if name:
                    entry["name"] = name[:100]
                if getattr(u, "language_code", None):
                    entry["language"] = u.language_code
            if verified is not None:
                entry["verified"] = bool(verified)
            if message is not None:
                entry["content_type"] = getattr(message, "content_type", "unknown")
                preview = self._message_preview(message)
                if preview:
                    entry["preview"] = preview
            if items:
                entry["window_count"] = len(items)
                types = list(dict.fromkeys(getattr(it.message, "content_type", "unknown") for it in items))
                entry["content_type"] = ",".join(types)
                previews = [self._message_preview(it.message) for it in items]
                non_empty = [p for p in previews if p]
                if non_empty:
                    entry["preview"] = " | ".join(non_empty)[:400]
                    entry["messages"] = non_empty[:10]
            if score is not None:
                entry["score"] = round(float(score), 4)
            if model:
                entry["model"] = model
            if latency_ms is not None:
                entry["latency_ms"] = round(float(latency_ms), 1)
            if detail:
                entry["detail"] = str(detail)[:200]
            if extra:
                for k, v in extra.items():
                    if v is not None and k not in entry:
                        entry[k] = v

            parent = os.path.dirname(self.audit_log_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            line = json.dumps(entry, ensure_ascii=False) + "\n"
            with self._audit_lock:
                with open(self.audit_log_path, "a", encoding="utf-8") as f:
                    f.write(line)
        except Exception as e:
            self.logger.error(f"[JevGuard] 写入审计日志失败: {e}")

    def record_tguard_event(self, event: str, user_id: int, **kwargs):
        """Record Bot-side TGuard verification lifecycle events into audit.jsonl."""
        extra: dict[str, Any] = {}
        for key in ("token", "timeout_sec", "elapsed_sec", "trigger"):
            if kwargs.get(key) is not None:
                extra[key] = kwargs[key]
        self._record_audit(
            event,
            user_id,
            verified=(event == "tguard_verified"),
            detail=kwargs.get("detail"),
            extra=extra or None,
        )

    def _is_trusted_user(self, cursor: Any, user_id: int) -> bool:
        """A user is trusted once they have a topic with at least one admin reply."""
        cursor.execute("SELECT thread_id FROM topics WHERE user_id = ? LIMIT 1", (user_id,))
        row = cursor.fetchone()
        if not row:
            return False
        thread_id = row[0]
        cursor.execute(
            "SELECT 1 FROM messages WHERE topic_id = ? AND in_group = 1 LIMIT 1",
            (thread_id,),
        )
        return cursor.fetchone() is not None

    def _has_evaluable_content(self, items: list[BufferedMessage]) -> bool:
        for it in items:
            m = it.message
            if (
                getattr(m, "text", None)
                or getattr(m, "caption", None)
                or getattr(m, "document", None)
                or getattr(m, "photo", None)
                or getattr(m, "video", None)
            ):
                return True
        return False

    def intercept_user_message(
        self,
        message: Any,
        msg_text: Optional[str],
        msg_caption: Optional[str],
        cursor: Any,
        db: Any,
    ):
        """Replacement for MessageHandler._handle_user_message."""
        if not self.jev_client.configured or getattr(message, "_jev_approved", False):
            return self._original_handle_user_message(message, msg_text, msg_caption, cursor, db)

        start_time = time.time()
        user_id = message.from_user.id

        # Run BetterForward's built-in ban, captcha, and permission checks first.
        if self.handler._reject_blocked_user(message, cursor, start_time):
            self._record_audit("blocked_ban", user_id, message=message, verified=False)
            return

        if not self.handler._check_captcha(message, cursor, db):
            elapsed = (time.time() - start_time) * 1000.0
            preview = self._message_preview(message) or "None"
            active_token = None
            cache = getattr(self.handler, "cache", None)
            if cache is not None:
                active_token = cache.get(f"tguard_token_{user_id}")
            self.logger.info(
                f"[JevGuard] 用户 {user_id} 消息被验证码拦截 (类型: {message.content_type}, 内容: {preview[:80]}, {elapsed:.2f}ms)"
            )
            self._record_audit(
                "blocked_captcha",
                user_id,
                message=message,
                verified=False,
                latency_ms=elapsed,
                extra={"token": active_token} if active_token else None,
            )
            return

        denied_permissions = self.handler._get_denied_permissions(message)
        if denied_permissions and self.handler._handle_permission_restriction(message, denied_permissions):
            elapsed = (time.time() - start_time) * 1000.0
            self.logger.info(
                f"[JevGuard] 用户 {user_id} 消息被权限拦截: {', '.join(denied_permissions)} ({elapsed:.2f}ms)"
            )
            self._record_audit(
                "blocked_permission",
                user_id,
                message=message,
                verified=True,
                latency_ms=elapsed,
                detail=",".join(denied_permissions),
            )
            return

        # Existing trusted contacts (admin has already replied in their topic) bypass Jev with 0 delay.
        if self._is_trusted_user(cursor, user_id):
            self._record_audit("forwarded", user_id, message=message, verified=True, detail="trusted")
            return self._original_handle_user_message(message, msg_text, msg_caption, cursor, db)

        # New or un-replied user: enqueue into the 30-second rolling time window.
        now = time.time()
        item = BufferedMessage(
            received_at=now,
            message=message,
            msg_text=msg_text,
            msg_caption=msg_caption,
        )

        with self._lock:
            if self._stopped:
                # Shutting down: don't hold new messages in timers.
                message._jev_approved = True
                return self._original_handle_user_message(message, msg_text, msg_caption, cursor, db)

            buf = self._buffers.get(user_id)
            if buf is None:
                buf = UserBuffer(first_at=now, generation=1, items=[item])
                self._buffers[user_id] = buf
            else:
                if buf.timer is not None:
                    buf.timer.cancel()
                buf.generation += 1
                buf.items.append(item)

            rolling_deadline = now + self.window_seconds
            hard_deadline = buf.first_at + self.window_max_seconds
            delay = max(0.0, min(rolling_deadline, hard_deadline) - now)
            gen = buf.generation
            count = len(buf.items)

            timer = threading.Timer(delay, self._flush_user, args=(user_id, gen))
            timer.daemon = True
            buf.timer = timer
            timer.start()

        self.logger.info(
            f"[JevGuard] 新用户 {user_id} 消息进入滚动窗口 (累计 {count} 条，预计 {delay:.1f}s 后由 Jev 判定)"
        )

    def _get_and_update_history(
        self, user_id: int, now: float, batch_summaries: list[dict]
    ) -> list[dict]:
        """Return prior messages inside rolling TTL window, then append current batch."""
        cutoff = now - self.context_ttl_seconds
        with self._lock:
            existing = self._recent_history.get(user_id, [])
            fresh_prior = [(ts, s) for ts, s in existing if ts >= cutoff]
            prior_dicts = [s for _, s in fresh_prior]

            updated = (fresh_prior + [(now, s) for s in batch_summaries])[-MAX_HISTORY_PER_USER:]
            self._recent_history[user_id] = updated
            self._recent_history.move_to_end(user_id)

            while len(self._recent_history) > MAX_HISTORY_USERS:
                self._recent_history.popitem(last=False)

        return prior_dicts

    def _check_keyword_spam(self, items: list[BufferedMessage]) -> Optional[dict]:
        """Also check BetterForward's keyword detector across both text and caption."""
        mgr = getattr(self.handler, "spam_detector_manager", None)
        if not mgr:
            return None
        for it in items:
            is_spam, info = mgr.detect_spam(it.message)
            if is_spam:
                return info or {"detector": "Keyword Detector", "method": "keyword"}
            # Also check caption with KeywordSpamDetector if present
            caption = getattr(it.message, "caption", None)
            if caption:
                for det in mgr.get_all_detectors():
                    checker = getattr(det, "_check_message_text", None)
                    if callable(checker):
                        matched = checker(caption)
                        if matched:
                            return {
                                "detector": det.get_name(),
                                "method": "keyword_caption",
                                "matched": matched,
                            }
        return None

    def _flush_user(self, user_id: int, expected_generation: Optional[int]):
        with self._lock:
            buf = self._buffers.get(user_id)
            if buf is None:
                return
            if expected_generation is not None and buf.generation != expected_generation:
                return
            if buf.timer is not None:
                buf.timer.cancel()
            del self._buffers[user_id]

        items = buf.items
        if not items:
            return

        # Re-check DB status (banned or admin replied while waiting).
        if self._get_db_conn is not None:
            try:
                with self._get_db_conn(self.handler.db_path) as db:
                    cur = db.cursor()
                    if self._is_blocked_fn is not None and self._is_blocked_fn(cur, user_id):
                        self.logger.info(f"[JevGuard] 用户 {user_id} 在等待窗口期间已被封禁，丢弃 {len(items)} 条消息")
                        return
                    if self._is_trusted_user(cur, user_id):
                        self.logger.info(f"[JevGuard] 用户 {user_id} 已获管理员回复，直接放行 {len(items)} 条消息")
                        self._deliver_approved(items)
                        return
            except Exception as e:
                self.logger.error(f"[JevGuard] 检查用户 {user_id} 数据库状态失败，按正常流程继续: {e}")

        # 1. Fast local keyword check (text + caption).
        kw_info = self._check_keyword_spam(items)
        if kw_info is not None:
            self.logger.info(
                f"[JevGuard] 关键词拦截新用户 {user_id} 的 {len(items)} 条消息: {kw_info}"
            )
            self._record_audit(
                "keyword_spam",
                user_id,
                items=items,
                verified=True,
                detail=str(kw_info.get("matched") or kw_info.get("method") or "keyword"),
            )
            self._divert_to_spam_topic(user_id, items, kw_info)
            return

        # 2. Semantic classification via Jev.
        now = time.time()
        batch_summaries = [
            serialize_message(it.message, buf.first_at, it.received_at) for it in items
        ]
        prior_context = self._get_and_update_history(user_id, now, batch_summaries)
        user_info = serialize_user(getattr(items[0].message, "from_user", None))

        if self._has_evaluable_content(items):
            try:
                result = self.jev_client.classify(user_info, batch_summaries, prior_context)
            except Exception as e:
                self.logger.error(f"[JevGuard] 调用 Jev API 失败 (fail-open 放行用户 {user_id}): {e}")
                self._record_audit("jev_error_pass", user_id, items=items, verified=True, detail=str(e))
                result = None

            if result is not None:
                score = result["score"]
                model = result["model"]
                latency_ms = result["latency_ms"]
                if score >= self.spam_threshold:
                    will_auto_ban = self.auto_ban_threshold > 0 and score >= self.auto_ban_threshold
                    self.logger.info(
                        f"[JevGuard] 拦截新用户 {user_id} 的 {len(items)} 条广告消息 "
                        f"(model={model}, confidence={score:.2%}, latency={latency_ms:.0f}ms)"
                    )
                    if will_auto_ban:
                        self._auto_ban_user(items[0].message)
                    self._record_audit(
                        "jev_spam",
                        user_id,
                        items=items,
                        verified=not will_auto_ban,
                        score=score,
                        model=model,
                        latency_ms=latency_ms,
                        detail="auto_banned" if will_auto_ban else None,
                    )
                    spam_info = {
                        "detector": f"Jev ({model})",
                        "method": "semantic_rolling_window",
                        "confidence": score,
                        "window_count": len(items),
                        "auto_banned": will_auto_ban,
                    }
                    self._divert_to_spam_topic(user_id, items, spam_info)
                    return

                self.logger.info(
                    f"[JevGuard] 放行新用户 {user_id} 的 {len(items)} 条消息 "
                    f"(model={model}, spam_score={score:.2%}, latency={latency_ms:.0f}ms)"
                )
                self._record_audit(
                    "jev_ham",
                    user_id,
                    items=items,
                    verified=True,
                    score=score,
                    model=model,
                    latency_ms=latency_ms,
                )

        self._deliver_approved(items)

    def _deliver_approved(self, items: list[BufferedMessage]):
        for it in items:
            try:
                it.message._jev_approved = True
                self.handler.handle_message(it.message)
            except Exception as e:
                self.logger.error(
                    f"[JevGuard] 放行转发用户 {it.message.from_user.id} 消息失败: {e}",
                    exc_info=True,
                )

    def _divert_to_spam_topic(
        self, user_id: int, items: list[BufferedMessage], spam_info: dict
    ):
        spam_topic_id = self.handler.cache.get("spam_topic_id")
        first_fwd_id = None
        for it in items:
            try:
                fwd_msgs = self.handler._send_message_by_type(
                    it.message,
                    it.msg_text,
                    it.msg_caption,
                    self.handler.group_id,
                    spam_topic_id,
                    None,
                    silent=True,
                )
                if first_fwd_id is None and fwd_msgs:
                    first_fwd_id = fwd_msgs[0].message_id
            except Exception as e:
                self.logger.error(f"[JevGuard] 转发垃圾消息到垃圾话题失败: {e}")

        lines = [
            "🚫 [Jev 语义拦截]",
            f"用户ID: {user_id}",
            f"检测器: {spam_info.get('detector', 'Jev')}",
            f"窗口消息数: {len(items)}",
        ]
        if "confidence" in spam_info:
            lines.append(f"垃圾置信度: {spam_info['confidence']:.2%}")
        if "matched" in spam_info:
            lines.append(f"命中关键词: {spam_info['matched']}")
        if spam_info.get("auto_banned"):
            lines.append("处理动作: 已自动封禁")

        try:
            self.handler.bot.send_message(
                self.handler.group_id,
                "\n".join(lines),
                message_thread_id=spam_topic_id,
                reply_to_message_id=first_fwd_id,
                disable_notification=True,
            )
        except Exception as e:
            self.logger.error(f"[JevGuard] 发送垃圾拦截汇总提示失败: {e}")

    def _auto_ban_user(self, message: Any):
        if self._get_db_conn is None:
            return
        user = getattr(message, "from_user", None)
        if user is None:
            return
        try:
            captcha_mgr = getattr(self.handler, "captcha_manager", None)
            lock_fn = getattr(captcha_mgr, "user_lock", None)
            remove_fn = getattr(captcha_mgr, "remove_user_verification", None)

            def _do_ban():
                with self._get_db_conn(self.handler.db_path) as db:
                    db.execute(
                        "INSERT OR IGNORE INTO blocked_users (user_id, username, first_name, last_name) "
                        "VALUES (?, ?, ?, ?)",
                        (user.id, user.username, user.first_name, user.last_name),
                    )
                    if callable(remove_fn):
                        remove_fn(user.id, db)

            if callable(lock_fn):
                with lock_fn(user.id):
                    _do_ban()
            else:
                _do_ban()
            self.logger.info(f"[JevGuard] 已自动封禁高置信度广告用户 {user.id}")
        except Exception as e:
            self.logger.error(f"[JevGuard] 自动封禁用户 {user.id} 失败: {e}")

    def flush_all(self):
        """Flush all pending buffered users synchronously (called on shutdown)."""
        with self._lock:
            self._stopped = True
            pending_users = list(self._buffers.keys())
            for uid in pending_users:
                buf = self._buffers.get(uid)
                if buf and buf.timer is not None:
                    buf.timer.cancel()

        for uid in pending_users:
            try:
                self._flush_user(uid, expected_generation=None)
            except Exception as e:
                self.logger.error(f"[JevGuard] 退出时刷新用户 {uid} 缓冲失败: {e}")


def build_guard_from_env(
    handler: Any,
    original_handle_user_message: Callable,
    logger: Any,
    get_db_conn: Callable[[str], Any],
    is_blocked_fn: Callable[[Any, int], bool],
) -> RollingWindowJevGuard:
    client = JevClient(
        api_key=os.getenv("JEV_API_KEY", ""),
        api_url=os.getenv("JEV_API_URL", DEFAULT_JEV_URL),
        model=os.getenv("JEV_MODEL", DEFAULT_JEV_MODEL),
        timeout=_env_float("JEV_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS, 1.0, 60.0),
    )
    return RollingWindowJevGuard(
        handler=handler,
        original_handle_user_message=original_handle_user_message,
        jev_client=client,
        logger=logger,
        window_seconds=_env_float("JEV_WINDOW_SECONDS", DEFAULT_WINDOW_SECONDS, 1.0, 300.0),
        window_max_seconds=_env_float("JEV_WINDOW_MAX_SECONDS", DEFAULT_WINDOW_MAX_SECONDS, 5.0, 600.0),
        context_ttl_seconds=_env_float("JEV_CONTEXT_TTL_SECONDS", DEFAULT_CONTEXT_TTL_SECONDS, 30.0, 3600.0),
        spam_threshold=_env_float("JEV_SPAM_THRESHOLD", DEFAULT_THRESHOLD, 0.1, 0.99),
        auto_ban_threshold=_env_float("JEV_AUTO_BAN_THRESHOLD", 0.0, 0.0, 1.0),
        get_db_conn=get_db_conn,
        is_blocked_fn=is_blocked_fn,
        audit_log_path=os.getenv("JEV_AUDIT_LOG_PATH", DEFAULT_AUDIT_LOG_PATH),
    )
