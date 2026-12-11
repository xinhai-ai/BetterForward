"""
Update-safe BetterForward entrypoint that attaches RollingWindowJevGuard
without modifying upstream container files.
"""

import os
import sys

# Ensure both /app and /app/custom are importable.
for path in ("/app", "/app/custom"):
    if path not in sys.path:
        sys.path.insert(0, path)

from src.bot import TGBot
from src.config import args, logger, _
from src.utils.db_helper import get_db_connection
from src.utils.helpers import is_user_blocked
from jev_guard import build_guard_from_env


def attach_jev_guard(bot: TGBot):
    handler = getattr(bot, "message_handler", None)
    if handler is None or not hasattr(handler, "_handle_user_message"):
        logger.warning("[JevGuard] 未找到 MessageHandler._handle_user_message，跳过挂载（保持原生行为）")
        return None

    original_handle = handler._handle_user_message
    guard = build_guard_from_env(
        handler=handler,
        original_handle_user_message=original_handle,
        logger=logger,
        get_db_conn=get_db_connection,
        is_blocked_fn=is_user_blocked,
    )

    if not guard.jev_client.configured:
        logger.warning("[JevGuard] 未配置 JEV_API_KEY，Jev 语义过滤处于未激活状态")
        return None

    handler._handle_user_message = guard.intercept_user_message
    handler._jev_guard = guard
    captcha_mgr = getattr(handler, "captcha_manager", None)
    if captcha_mgr is not None and hasattr(captcha_mgr, "on_tguard_event"):
        captcha_mgr.on_tguard_event = guard.record_tguard_event

    original_stop = bot.stop

    def wrapped_stop():
        try:
            guard.flush_all()
        except Exception as e:
            logger.error(f"[JevGuard] 停止时刷新缓冲失败: {e}")
        return original_stop()

    bot.stop = wrapped_stop

    auto_ban_desc = f"{guard.auto_ban_threshold:.2f}" if guard.auto_ban_threshold > 0 else "off"
    logger.info(
        f"[JevGuard] 已启用滚动窗口语义过滤: model={guard.jev_client.model}, "
        f"window={guard.window_seconds:.0f}s (max={guard.window_max_seconds:.0f}s), "
        f"threshold={guard.spam_threshold:.2f}, auto_ban={auto_ban_desc}, "
        f"context_ttl={guard.context_ttl_seconds:.0f}s"
    )
    return guard


if __name__ == "__main__":
    if not args.token or not args.group_id:
        logger.error(_("Token or group ID is empty"))
        sys.exit(1)

    bot = TGBot(args.token, args.group_id, num_workers=args.workers)
    attach_jev_guard(bot)
    try:
        bot.run()
    except KeyboardInterrupt:
        logger.info(_("Exiting..."))
        bot.stop()
        sys.exit(0)
