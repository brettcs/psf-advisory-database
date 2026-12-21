"""Sentry cron monitoring"""

import contextlib
import os
import time
from collections import abc

import sentry_sdk

STATUS_IN_PROGRESS = "in_progress"
STATUS_OK = "ok"
STATUS_ERROR = "error"


def init_sentry() -> None:
    """Initialize the Sentry SDK with the DSN from the env"""
    if dsn := os.environ.get("SENTRY_DSN"):
        print("Initializing Sentry monitoring")
    else:
        print("No SENTRY_DSN set, skipping Sentry monitoring")
    sentry_sdk.init(
        dsn=dsn,
        auto_enabling_integrations=False,
        traces_sample_rate=0,
    )


@contextlib.contextmanager
def cron(monitor_slug: str) -> abc.Iterator[None]:
    start_time = time.monotonic()
    try:
        check_in_id = sentry_sdk.crons.capture_checkin(
            monitor_slug=monitor_slug,
            status=STATUS_IN_PROGRESS,
        )
    except ImportError, AttributeError:
        check_in_id = None
    try:
        yield
    except Exception:
        sentry_sdk.capture_exception()
        status = STATUS_ERROR
        raise
    else:
        status = STATUS_OK
    finally:
        if check_in_id is not None:
            sentry_sdk.crons.capture_checkin(
                monitor_slug=monitor_slug,
                status=status,
                duration=time.monotonic() - start_time,
                check_in_id=check_in_id,
            )
