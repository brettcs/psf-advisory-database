import os

import pytest

from psf_advisorydb import sentry


@pytest.fixture(scope="session", autouse=True)
def session_env():
    os.environ.pop("CVE_API_TOKEN", None)
    os.environ.pop("DRY_RUN", None)
    os.environ.pop("GH_API_TOKEN", None)
    os.environ.pop("SENTRY_DSN", None)
    sentry.init_sentry()
