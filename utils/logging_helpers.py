from __future__ import annotations

from logging import Logger
from typing import Optional

from utils.structs import TaskInfo


def structured_log_prefix(channel: Optional[str] = None, email: Optional[str] = None) -> str:
    """
    Build the `[CHANNEL][email]` marker that should trail each message.
    """
    # channel_value = (channel or 'TOOLS').upper()
    email_value = email or 'SYSTEM'
    return f"[{email_value}]"


def format_structured_log(message: str,
                          channel: Optional[str] = None,
                          email: Optional[str] = None) -> str:
    """Attach the structured suffix to any arbitrary message."""
    suffix = structured_log_prefix(channel=channel, email=email)
    return f"{message.strip()} - {suffix}"


def log_step(logger: Logger,
             task_info: Optional[TaskInfo],
             completed: str,
             next_step: Optional[str] = None,
             *,
             level: str = 'debug',
             channel: Optional[str] = None) -> None:
    """
    Emit a LOG entry explaining what has been completed and what comes next.

    Args:
        logger: Active logger instance.
        task_info: Current task context; used to pull the email for padding.
        completed: Human friendly description of the accomplished work.
        next_step: Optional description of the following action.
        level: Logging level method name (info, debug, warning, etc.).
        channel: Optional override for the channel block; defaults to 'TOOLS'.
    """
    email = getattr(task_info, 'email', None)
    summary = completed.strip()
    if next_step:
        summary = f"{summary}. Next: {next_step.strip()}"

    log_method = getattr(logger, level.lower(), logger.info)
    log_method(format_structured_log(summary, channel=channel or 'TOOLS', email=email))
