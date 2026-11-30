import copy
import os
import subprocess

import pytest

from psf_advisorydb import cpython2cve

from .fakecve import FakeCveApi, JSONObject
from .fakegh import FakeGHRepo, FakeGithub

CPYTHON_URL = "https://github.com/python/cpython"


@pytest.fixture(scope="module", autouse=True)
def cpython_repo(pytestconfig, tmp_path_factory):
    if "CPYTHON_REPO" in os.environ:
        return
    try:
        repo_path = pytestconfig.cache.mkdir("cpython.git")
    except AttributeError:
        repo_path = tmp_path_factory.mktemp("cpython.git", numbered=False)
    if not (repo_path / "objects").exists():
        subprocess.run(
            ["git", "clone", "--bare", "--tags", "--", CPYTHON_URL, str(repo_path)],
            check=True,
        )
    os.environ["CPYTHON_REPO"] = str(repo_path)


@pytest.fixture
def cve_2026_9669():
    repo = FakeGHRepo()
    repo._add_pr(150600, "5755d0f083949ff3c5bf3a37e673e24e306b036e")
    repo._add_pr(151045, "d3ca26983dfbccdf609f24ff5877dc3118e4702d")
    repo._add_pr(151054, "157a5df8cb5d82b33f918a7489e72ce95ceb12b6")
    repo._add_pr(151055, "619a12b2e545391dc436b3af79dda22337382a6f")
    repo._add_pr(151057, "991e6cf86496718c4ef00b362d640e00cb5c85b2")
    repo._add_pr(151132, "1ba6135eae75ad8413413caeeedb56ae72320636")
    repo._add_pr(151133, "938ec030e90c5e53f1faac6fab1643f14e4f4a79")
    repo._add_issue(150599)
    gh_api = FakeGithub._from_repo(repo)
    cve_api = FakeCveApi._from_files("CVE-2026-9669")
    return cve_api, gh_api


def set_affected_versions(
    cve_record: JSONObject, less_than: str, version: str = "0"
) -> None:
    """Helper to reset the affected version range in a CVE record

    The intended use is to set a single, simple version range like we
    usually use in CVEs before the cron works on them.
    """
    for tool in cve_record["containers"]["cna"]["affected"]:
        tool["versions"] = [
            {
                "lessThan": less_than,
                "status": "affected",
                "version": version,
                "versionType": "python",
            },
        ]


def test_cve_unchanged(cve_2026_9669):
    cve_api, gh_api = cve_2026_9669
    expected = cve_api.show_cve_record("CVE-2026-9669")

    cpython2cve.main(cve_api, gh_api)

    assert cve_api._records["CVE-2026-9669"] == expected


def test_cve_ranges_set(cve_2026_9669):
    cve_api, gh_api = cve_2026_9669
    expected = cve_api.show_cve_record("CVE-2026-9669")
    set_affected_versions(cve_api._records["CVE-2026-9669"], "3.15.0")

    cpython2cve.main(cve_api, gh_api)

    assert cve_api._records["CVE-2026-9669"] == expected
