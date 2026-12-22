import copy
import itertools
import os
import subprocess
from unittest import mock

import pytest
from packaging.version import Version

from psf_advisorydb import cpython2cve
from psf_advisorydb.cpython2cve import CPythonVersion as CPyVer
from psf_advisorydb.cveutil import VersionRange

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


@pytest.mark.parametrize(
    "start_v,exp_v",
    [
        ("3.10.0", "3.10.1"),
        ("3.11.9", "3.11.10"),
        ("3.12.0a2", "3.12.0a3"),
        ("3.13.0b3", "3.13.0b4"),
        ("3.14.2rc1", "3.14.2rc2"),
    ],
)
def test_cpython_version_next_release(start_v, exp_v):
    actual = CPyVer(start_v).next_release()
    assert actual == CPyVer(exp_v)


@pytest.mark.parametrize(
    "start_v,exp_v",
    [
        ("3.10.0", "3.11.0"),
        ("3.11.9", "3.12.0"),
        ("3.12.0a2", "3.13.0"),
        ("3.13.0b3", "3.14.0"),
        ("3.14.2rc1", "3.15.0"),
    ],
)
def test_cpython_version_next_feature_version(start_v, exp_v):
    actual = CPyVer(start_v).next_feature_version()
    assert actual == CPyVer(exp_v)


@pytest.mark.parametrize(
    "start_v,exp_v",
    [
        ("3.10.0", "3.10.0"),
        ("3.11.9", "3.11.0"),
        ("3.12.0a2", "3.12.0a1"),
        ("3.9.1a1", "3.9.0"),
        ("3.13.0b3", "3.13.0a1"),
        ("3.13.3b1", "3.13.0"),
        ("3.14.0rc1", "3.14.0a1"),
        ("3.14.1rc1", "3.14.0"),
    ],
)
def test_cpython_version_first_feature_version(start_v, exp_v):
    actual = CPyVer(start_v).first_feature_version()
    assert actual == CPyVer(exp_v)


@pytest.mark.parametrize(
    "prefix,vstr,prestr,suffix",
    list(
        itertools.product(
            ["v", ""],
            ["3", "3.0", "3.5", "3.10", "3.0.0", "3.9.9", "3.10.10", "3.11.12"],
            ["a1", "a4", "b1", "b3", "rc1", "rc2"],
            ["\n", ""],
        )
    ),
)
def test_cpython_version_from_git_tag(prefix, vstr, prestr, suffix):
    expected = None if vstr.count(".") < 2 else Version(vstr + prestr)
    actual = CPyVer.from_git_tag(prefix + vstr + prestr + suffix)
    assert actual == expected


@pytest.mark.parametrize(
    "commit_ish,exp_v",
    [
        ("5755d0f083949ff3c5bf3a37e673e24e306b036e", "3.16.0a1"),
        ("d3ca26983dfbccdf609f24ff5877dc3118e4702d", "3.15.0b3"),
        ("7d9da9208fc3dc126bebca6844dfe312afc43c34", "3.14.11"),
        ("157a5df8cb5d82b33f918a7489e72ce95ceb12b6", "3.14.6"),
        ("619a12b2e545391dc436b3af79dda22337382a6f", "3.13.14"),
        ("991e6cf86496718c4ef00b362d640e00cb5c85b2", "3.12.14"),
        ("1ba6135eae75ad8413413caeeedb56ae72320636", "3.11.16"),
        ("938ec030e90c5e53f1faac6fab1643f14e4f4a79", "3.10.21"),
    ],
)
def test_cpython_version_from_git(commit_ish, exp_v):
    actual = CPyVer.from_git(commit_ish)
    assert actual == CPyVer(exp_v)


@pytest.mark.parametrize(
    "vstr,expected",
    [
        ("0", (0,)),
        ("3.10", (3, 10)),
        ("3.10.0a1", (3, 10)),
        ("3.11.1b1", (3, 11)),
        ("3.12.2rc2", (3, 12)),
        ("3.13.0", (3, 13)),
        ("3.14.4", (3, 14)),
        ("3.15.10", (3, 15)),
    ],
)
def test_cpython_feature_version(vstr, expected):
    assert CPyVer(vstr).feature_version() == expected


@pytest.mark.parametrize(
    "srclist,expected",
    [
        (["3.12.2", "3.10.0", "3.11.1"], ["3.10.0", "3.11.1", "3.12.2"]),
        (["3.10.10", "3.11.11", "3.11.1", "3.10.0"], ["3.10.0", "3.11.1"]),
        (["3.10.0rc1", "3.10.0", "3.10.0a1", "3.10.0b1"], ["3.10.0a1"]),
        (["3.10.0", "3.10.1rc1", "3.11.3", "3.11.11"], ["3.10.0", "3.11.3"]),
    ],
)
def test_first_release_per_feature_version(srclist, expected):
    actual = [
        str(v)
        for v in cpython2cve.first_release_per_feature_version(
            CPyVer(vstr) for vstr in srclist
        )
    ]
    assert actual == expected


@pytest.fixture
def mock_fixed_versions(monkeypatch):
    patch = mock.Mock(
        spec=cpython2cve.first_release_per_feature_version,
        return_value=(),
    )
    monkeypatch.setattr(
        "psf_advisorydb.cpython2cve.first_release_per_feature_version", patch
    )
    return patch


@pytest.mark.parametrize(
    "beginning,cve_range_pairs",
    list(
        itertools.product(
            ["0", "3.0.0", "3.5.1"],
            [
                # In these tuples, None means "use beginning"
                # Base case - fill in everything
                [],
                [(None, "3.10.0")],
                # Fill in older backports
                [(None, "3.8.2"), ("3.9.0", "3.9.1")],
                # Fill in newer backports
                [(None, "3.5.5"), ("3.6.0", "3.6.4")],
                # Fill in both edges
                [("3.6.0", "3.6.4"), ("3.7.0", "3.7.3")],
                [("3.7.0", "3.7.3"), ("3.8.0", "3.8.2")],
                # Fill in middle
                [(None, "3.5.5"), ("3.6.0", "3.9.1")],
                # Fill in gaps
                [(None, "3.5.5"), ("3.6.0", "3.7.3"), ("3.8.0", "3.9.1")],
                [("3.6.0", "3.6.4"), ("3.8.0", "3.8.2")],
            ],
        )
    ),
)
def test_update_version_ranges_full_range(
    beginning,
    cve_range_pairs,
    mock_fixed_versions,
):
    if beginning != "0" and (not cve_range_pairs or cve_range_pairs[0][0] is not None):
        # Doesn't make sense to test this pairing - when the function sees
        # the 3.5.5 fix, it can only use 0 as the start of the new range.
        return
    expected = [
        VersionRange(CPyVer(beginning), CPyVer("3.5.5")),
        VersionRange(CPyVer("3.6.0"), CPyVer("3.6.4")),
        VersionRange(CPyVer("3.7.0"), CPyVer("3.7.3")),
        VersionRange(CPyVer("3.8.0"), CPyVer("3.8.2")),
        VersionRange(CPyVer("3.9.0"), CPyVer("3.9.1")),
    ]
    mock_fixed_versions.return_value = [vrange.stop for vrange in expected]
    cve_vranges = [
        VersionRange(CPyVer(start or beginning), CPyVer(stop))
        for start, stop in cve_range_pairs
    ]

    actual = cpython2cve.update_version_ranges_with_fixes(
        cve_vranges,
        (),
        os.environ["CPYTHON_REPO"],
    )

    assert list(actual) == expected


@pytest.mark.parametrize(
    "beginning,ending",
    list(
        itertools.product(
            ["0", "3.4.1", "3.6.0", "3.8.0"], ["3.5.5", "3.7.3", "3.9.1", "3.10.0"]
        )
    ),
)
def test_update_version_ranges_wide_ranges(
    beginning,
    ending,
    mock_fixed_versions,
):
    try:
        cve_vrange = VersionRange(CPyVer(beginning), CPyVer(ending))
    except ValueError:
        # start > stop - doesn't make sense to test this case
        return
    first_patch_ver = CPyVer("3.5.5")
    if cve_vrange.start < first_patch_ver:
        beginning_ver = cve_vrange.start
    else:
        beginning_ver = CPyVer("0")
    expected = [
        VersionRange(beginning_ver, first_patch_ver),
        VersionRange(CPyVer("3.6.0"), CPyVer("3.7.3")),
        VersionRange(CPyVer("3.8.0"), CPyVer("3.9.1")),
    ]
    mock_fixed_versions.return_value = [vrange.stop for vrange in expected]

    actual = cpython2cve.update_version_ranges_with_fixes(
        [cve_vrange],
        (),
        os.environ["CPYTHON_REPO"],
    )

    assert list(actual) == expected


@pytest.mark.parametrize(
    "beginning,suffix",
    list(itertools.product(["0", "3.0.1", "3.5.0"], ["a3", "b2", "rc1"])),
)
def test_update_version_ranges_with_prerelease(
    beginning,
    suffix,
    mock_fixed_versions,
):
    expected = [
        VersionRange(CPyVer(beginning), CPyVer("3.8.2")),
        VersionRange(CPyVer("3.9.0a1"), CPyVer("3.9.0" + suffix)),
    ]
    mock_fixed_versions.return_value = [vrange.stop for vrange in expected]

    actual = cpython2cve.update_version_ranges_with_fixes(
        [VersionRange(CPyVer(beginning), CPyVer("3.9.0"))],
        (),
        os.environ["CPYTHON_REPO"],
    )

    assert list(actual) == expected


@pytest.fixture
def cve_2026_3479():
    """This CVE has multiple commits on main addressing it"""
    repo = FakeGHRepo()
    repo._add_pr(146122, "bcdf231946b1da8bdfbab4c05539bb0cc964a1c7")
    repo._add_pr(148197, "cf59bf76470f3d75ad47d80ffb8ce76b64b5e943")
    repo._add_pr(148206, "d786d59a8f7196bb630100a869f28ad13436b59c")
    repo._add_pr(148205, "5af6ce3e7b643a30a02d22245c1e3f4a8bc0a1fe")
    repo._add_issue(146121)
    gh_api = FakeGithub._from_repo(repo)
    cve_api = FakeCveApi._from_files("CVE-2026-3479")
    return cve_api, gh_api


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


@pytest.fixture
def cve_2026_119170():
    """This CVE affects a single release (CPython 3.14.10)"""
    repo = FakeGHRepo()
    repo._add_pr(160984, "7d9da9208fc3dc126bebca6844dfe312afc43c34")
    repo._add_issue(160923)
    gh_api = FakeGithub._from_repo(repo)
    cve_api = FakeCveApi._from_files("CVE-2026-119170")
    return cve_api, gh_api


@pytest.fixture
def cve_2026_124249():
    """This CVE already has multiple version ranges but more to add from Git"""
    repo = FakeGHRepo()
    repo._add_pr(161570, "8eb3d2c1c41ca7ce628554413981c1eb763a1494")
    repo._add_pr(161579, "4e9d037f1cfc8e29efcb1f67bc668e06ff2b6643")
    repo._add_pr(161580, "ac1d49f4fbb33941475c5aa3cb663ab39d64cb73")
    repo._add_pr(161581, "56d893d8d44b75f2bd70d41d4a943346247d4603")
    repo._add_pr(161582, "c43d8adf46d7a73d9d8d4a671aa8d3f15467aca4")
    repo._add_issue(161569)
    gh_api = FakeGithub._from_repo(repo)
    cve_api = FakeCveApi._from_files("CVE-2026-124249")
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


@pytest.mark.parametrize("version", ["0", "3.10.0", "3.14.5"])
def test_cve_with_single_version_set(cve_2026_119170, version):
    cve_api, gh_api = cve_2026_119170
    expected = cve_api.show_cve_record("CVE-2026-119170")
    set_affected_versions(cve_api._records["CVE-2026-119170"], "3.15.0", version)
    set_affected_versions(expected, "3.14.11", version)

    cpython2cve.main(cve_api, gh_api)

    assert cve_api._records["CVE-2026-119170"] == expected


def test_cve_with_single_version_unchanged(cve_2026_119170):
    cve_api, gh_api = cve_2026_119170
    expected = cve_api.show_cve_record("CVE-2026-119170")

    cpython2cve.main(cve_api, gh_api)

    assert cve_api._records["CVE-2026-119170"] == expected


def test_cve_with_multiple_main_commits_unchanged(cve_2026_3479):
    cve_api, gh_api = cve_2026_3479
    expected = cve_api.show_cve_record("CVE-2026-3479")

    cpython2cve.main(cve_api, gh_api)

    assert cve_api._records["CVE-2026-3479"] == expected


def test_cve_with_multiple_main_commits_does_not_dup_version(cve_2026_3479):
    cve_api, gh_api = cve_2026_3479
    expected = cve_api.show_cve_record("CVE-2026-3479")
    set_affected_versions(cve_api._records["CVE-2026-3479"], "3.15.0", "0")

    cpython2cve.main(cve_api, gh_api)

    assert cve_api._records["CVE-2026-3479"] == expected


def test_cve_with_new_backports_updated(cve_2026_124249):
    cve_api, gh_api = cve_2026_124249

    cpython2cve.main(cve_api, gh_api)

    tools = cve_api._records["CVE-2026-124249"]["containers"]["cna"]["affected"]
    assert tools
    for tool in tools:
        assert tool["versions"] == [
            {
                "status": "affected",
                "version": "0",
                "lessThan": "3.12.17",
                "versionType": "python",
            },
            {
                "status": "affected",
                "version": "3.13.0",
                "lessThan": "3.13.19",
                "versionType": "python",
            },
            {
                "status": "affected",
                "version": "3.14.0",
                "lessThan": "3.14.11",
                "versionType": "python",
            },
            {
                "status": "affected",
                "version": "3.15.0",
                "lessThan": "3.15.3",
                "versionType": "python",
            },
            {
                "status": "affected",
                "version": "3.16.0a1",
                "lessThan": "3.16.0a2",
                "versionType": "python",
            },
        ]
