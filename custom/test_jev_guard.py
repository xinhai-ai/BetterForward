"""Unit tests for RollingWindowJevGuard."""

import json
import logging
import os
import sqlite3
import tempfile
import time
import unittest
from types import SimpleNamespace

from jev_guard import JevClient, RollingWindowJevGuard


class FakeResponse:
    def __init__(self, payload, status_code=200):
        self._payload = payload
        self.status_code = status_code

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def json(self):
        return self._payload


def make_message(user_id, text=None, caption=None, content_type="text", msg_id=1):
    return SimpleNamespace(
        message_id=msg_id,
        chat=SimpleNamespace(id=user_id, type="private"),
        from_user=SimpleNamespace(
            id=user_id,
            username="tester",
            first_name="Test",
            last_name=None,
            language_code="zh",
        ),
        text=text,
        caption=caption,
        content_type=content_type,
        entities=None,
        caption_entities=None,
        document=None,
        photo=[object()] if content_type == "photo" else None,
        video=object() if content_type == "video" else None,
        forward_origin=None,
        forward_from_chat=None,
    )


class FakeDBContext:
    def __init__(self, conn):
        self.conn = conn

    def __enter__(self):
        return self.conn

    def __exit__(self, *args):
        self.conn.commit()


class FakeHandler:
    def __init__(self, conn):
        self.conn = conn
        self.db_path = ":memory:"
        self.group_id = -100123456
        self.cache = {"spam_topic_id": 4}
        self.spam_detector_manager = None
        self.forwarded = []
        self.spam_diverted = []
        self.spam_alerts = []
        self.bot = SimpleNamespace(
            send_message=lambda chat_id, text, **kw: self.spam_alerts.append((chat_id, text, kw))
        )

    def _reject_blocked_user(self, message, cursor, start_time):
        return False

    def _check_captcha(self, message, cursor, db):
        return True

    def _get_denied_permissions(self, message):
        return []

    def _handle_permission_restriction(self, message, denied):
        return False

    def _send_message_by_type(self, message, msg_text, msg_caption, group_id, thread_id, reply_id, silent=False):
        self.spam_diverted.append((message.from_user.id, message.text or message.caption or message.content_type, thread_id))
        return [SimpleNamespace(message_id=999)]

    def original_handle_user_message(self, message, msg_text, msg_caption, cursor, db):
        self.forwarded.append((message.from_user.id, message.text))

    def handle_message(self, message):
        cur = self.conn.cursor()
        self._handle_user_message(message, message.text, message.caption, cur, self.conn)


class TestRollingWindowJevGuard(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.conn.execute("CREATE TABLE topics (id INTEGER PRIMARY KEY, user_id INTEGER, thread_id INTEGER)")
        self.conn.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, topic_id INTEGER, in_group BOOLEAN)")
        self.conn.execute("CREATE TABLE blocked_users (user_id INTEGER PRIMARY KEY, username TEXT, first_name TEXT, last_name TEXT)")
        self.logger = logging.getLogger("test_jev_guard")
        self.logger.setLevel(logging.CRITICAL)

    def tearDown(self):
        self.conn.close()

    def _is_blocked(self, cursor, user_id):
        cursor.execute("SELECT 1 FROM blocked_users WHERE user_id = ?", (user_id,))
        return cursor.fetchone() is not None

    def test_rolling_window_batches_spam_and_diverts(self):
        calls = []

        def fake_post(url, headers, json, timeout):
            calls.append(json)
            return FakeResponse({"model": "jev-1.14.0", "answers": {"is_spam": {"type": "noul", "noul": 0.99}}})

        handler = FakeHandler(self.conn)
        client = JevClient(api_key="test_key", http_post=fake_post)
        with tempfile.TemporaryDirectory() as tmpdir:
            audit_file = os.path.join(tmpdir, "audit.jsonl")
            guard = RollingWindowJevGuard(
                handler=handler,
                original_handle_user_message=handler.original_handle_user_message,
                jev_client=client,
                logger=self.logger,
                window_seconds=0.15,
                window_max_seconds=1.0,
                spam_threshold=0.75,
                get_db_conn=lambda _: FakeDBContext(self.conn),
                is_blocked_fn=self._is_blocked,
                audit_log_path=audit_file,
            )
            handler._handle_user_message = guard.intercept_user_message

            handler.handle_message(make_message(9001, "你好", msg_id=1))
            time.sleep(0.06)
            handler.handle_message(make_message(9001, "海搜中文搜索 @haisousou0", msg_id=2))
            time.sleep(0.06)
            handler.handle_message(make_message(9001, "飞机群发器 @FzdN1", msg_id=3))

            # Not flushed yet because window keeps rolling
            self.assertEqual(len(calls), 0)
            self.assertEqual(len(handler.forwarded), 0)

            time.sleep(0.25)

            self.assertEqual(len(calls), 1)
            self.assertEqual(len(calls[0]["state"]["window_messages"]), 3)
            self.assertEqual(len(handler.forwarded), 0)
            self.assertEqual(len(handler.spam_diverted), 3)
            self.assertEqual(len(handler.spam_alerts), 1)
            self.assertIn("99.00%", handler.spam_alerts[0][1])

            with open(audit_file, "r", encoding="utf-8") as f:
                rows = [json.loads(line) for line in f if line.strip()]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["action"], "jev_spam")
            self.assertEqual(rows[0]["score"], 0.99)
            self.assertEqual(rows[0]["window_count"], 3)

    def test_ham_batch_is_forwarded_in_order(self):
        def fake_post(url, headers, json, timeout):
            return FakeResponse({"model": "jev-1.14.0", "answers": {"is_spam": {"type": "noul", "noul": 0.05}}})

        handler = FakeHandler(self.conn)
        client = JevClient(api_key="test_key", http_post=fake_post)
        guard = RollingWindowJevGuard(
            handler=handler,
            original_handle_user_message=handler.original_handle_user_message,
            jev_client=client,
            logger=self.logger,
            window_seconds=0.12,
            window_max_seconds=1.0,
            spam_threshold=0.75,
            get_db_conn=lambda _: FakeDBContext(self.conn),
            is_blocked_fn=self._is_blocked,
            audit_log_path=None,
        )
        handler._handle_user_message = guard.intercept_user_message

        handler.handle_message(make_message(9002, "你好", msg_id=1))
        handler.handle_message(make_message(9002, "请问 VPS 脚本支持 Debian 12 吗？", msg_id=2))
        time.sleep(0.25)

        self.assertEqual(handler.forwarded, [(9002, "你好"), (9002, "请问 VPS 脚本支持 Debian 12 吗？")])
        self.assertEqual(len(handler.spam_diverted), 0)

    def test_trusted_user_bypasses_window_immediately(self):
        self.conn.execute("INSERT INTO topics (user_id, thread_id) VALUES (9003, 55)")
        self.conn.execute("INSERT INTO messages (topic_id, in_group) VALUES (55, 1)")
        self.conn.commit()

        calls = []
        handler = FakeHandler(self.conn)
        client = JevClient(api_key="test_key", http_post=lambda *a, **kw: calls.append(1))
        guard = RollingWindowJevGuard(
            handler=handler,
            original_handle_user_message=handler.original_handle_user_message,
            jev_client=client,
            logger=self.logger,
            window_seconds=30.0,
            get_db_conn=lambda _: FakeDBContext(self.conn),
            is_blocked_fn=self._is_blocked,
            audit_log_path=None,
        )
        handler._handle_user_message = guard.intercept_user_message

        handler.handle_message(make_message(9003, "老朋友消息", msg_id=1))
        self.assertEqual(handler.forwarded, [(9003, "老朋友消息")])
        self.assertEqual(len(calls), 0)

    def test_auto_ban_triggers_at_threshold(self):
        removed = []

        class FakeLock:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def fake_post(url, headers, json, timeout):
            return FakeResponse({"model": "jev-1.14.0", "answers": {"is_spam": {"type": "noul", "noul": 0.85}}})

        handler = FakeHandler(self.conn)
        handler.captcha_manager = SimpleNamespace(
            user_lock=lambda uid: FakeLock(),
            remove_user_verification=lambda uid, db: removed.append(uid),
        )
        client = JevClient(api_key="test_key", http_post=fake_post)
        guard = RollingWindowJevGuard(
            handler=handler,
            original_handle_user_message=handler.original_handle_user_message,
            jev_client=client,
            logger=self.logger,
            window_seconds=0.1,
            window_max_seconds=1.0,
            spam_threshold=0.75,
            auto_ban_threshold=0.8,
            get_db_conn=lambda _: FakeDBContext(self.conn),
            is_blocked_fn=self._is_blocked,
            audit_log_path=None,
        )
        handler._handle_user_message = guard.intercept_user_message

        handler.handle_message(make_message(9004, "群发器免费测试", msg_id=1))
        time.sleep(0.22)

        cur = self.conn.cursor()
        self.assertTrue(self._is_blocked(cur, 9004))
        self.assertEqual(removed, [9004])
        self.assertIn("已自动封禁", handler.spam_alerts[0][1])


if __name__ == "__main__":
    unittest.main()
