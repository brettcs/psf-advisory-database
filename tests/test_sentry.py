from unittest import mock

import pytest
import sentry_sdk

from psf_advisorydb import sentry


class SomeException(Exception):
    """Exception used only in tests with assertion utility methods"""

    def check(self, other):
        return isinstance(other, type(self)) and self.args == other.args

    def raises(self):
        return pytest.raises(check=self.check)


@pytest.fixture
def some_err(request):
    return SomeException(request.function.__name__)


@pytest.fixture
def mock_capture_exception(monkeypatch):
    patch = mock.Mock(wraps=sentry_sdk.capture_exception)
    monkeypatch.setattr("sentry_sdk.capture_exception", patch)
    return patch


@pytest.fixture
def mock_checkin(monkeypatch, request, mock_capture_exception):
    patch = mock.Mock(
        spec=sentry_sdk.crons.capture_checkin,
        return_value=request.function.__name__,
    )
    monkeypatch.setattr("sentry_sdk.crons.capture_checkin", patch)
    return patch


@pytest.mark.parametrize("dsn", [None, "https://public@o0.ingest.sentry.example/0"])
def test_init_with_dsn(monkeypatch, dsn) -> None:
    if dsn:
        monkeypatch.setenv("SENTRY_DSN", dsn)
    else:
        monkeypatch.delenv("SENTRY_DSN", raising=False)
    with mock.patch.object(sentry.sentry_sdk, "init") as init:
        sentry.init_sentry()
    init.assert_called_once()
    assert init.call_args.kwargs["dsn"] == dsn


def test_cron_success(mock_checkin) -> None:
    slug = "test-success"
    with sentry.cron(slug):
        pass

    start_call, end_call = mock_checkin.call_args_list
    assert start_call == mock.call(monitor_slug=slug, status=sentry.STATUS_IN_PROGRESS)
    assert end_call.kwargs.pop("duration") > 0
    assert end_call.kwargs == {
        "check_in_id": "test_cron_success",
        "monitor_slug": slug,
        "status": sentry.STATUS_OK,
    }


def test_cron_no_checkin_success(mock_checkin) -> None:
    mock_checkin.return_value = None
    slug = "test-no-checkin"
    with sentry.cron(slug):
        pass

    mock_checkin.assert_called_once_with(
        monitor_slug=slug, status=sentry.STATUS_IN_PROGRESS
    )


def test_cron_error(mock_checkin, some_err) -> None:
    slug = "test-error"
    with some_err.raises(), sentry.cron(slug):
        raise some_err

    start_call, end_call = mock_checkin.call_args_list
    assert start_call == mock.call(monitor_slug=slug, status=sentry.STATUS_IN_PROGRESS)
    assert end_call.kwargs.pop("duration") > 0
    assert end_call.kwargs == {
        "check_in_id": "test_cron_error",
        "monitor_slug": slug,
        "status": sentry.STATUS_ERROR,
    }


def test_cron_captures_exception(
    mock_capture_exception, mock_checkin, some_err
) -> None:
    with some_err.raises(), sentry.cron("test-capture"):
        raise some_err

    mock_capture_exception.assert_called_once_with()


def test_cron_no_checkin_error(mock_checkin, some_err) -> None:
    mock_checkin.return_value = None
    slug = "test-no-checkin-error"
    with some_err.raises(), sentry.cron(slug):
        raise some_err

    mock_checkin.assert_called_once_with(
        monitor_slug=slug, status=sentry.STATUS_IN_PROGRESS
    )
