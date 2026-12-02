import json
from pathlib import Path
from unittest import mock

import pytest
from packaging.version import Version

from psf_advisorydb import cveutil

CVE_DIR = Path(__file__).with_name("cvedb")


class CustomVersion(Version):
    pass


@pytest.fixture
def cve_env(monkeypatch):
    monkeypatch.setenv("CVE_USERNAME", "psf@example.org")
    monkeypatch.setenv("CVE_API_TOKEN", "psf_api_token")


def test_client_from_env(cve_env, monkeypatch):
    monkeypatch.setenv("CVE_ENV", "test")
    monkeypatch.setenv("CVE_ORG", "TestOrg")

    with mock.patch("cvelib.cve_api.CveApi", autospec=True) as cve_api:
        cveutil.client_from_env()

    cve_api.assert_called_once_with(
        org="TestOrg",
        username="psf@example.org",
        api_key="psf_api_token",
        env="test",
    )


def test_client_from_env_defaults(cve_env, monkeypatch):
    monkeypatch.delenv("CVE_ENV", raising=False)
    monkeypatch.delenv("CVE_ORG", raising=False)

    with mock.patch("cvelib.cve_api.CveApi", autospec=True) as cve_api:
        cveutil.client_from_env()

    cve_api.assert_called_once_with(
        org="PSF",
        username="psf@example.org",
        api_key="psf_api_token",
        env="prod",
    )


def cve_from_file(name):
    cve_path = (CVE_DIR / name).with_suffix(".json")
    with cve_path.open("rb") as cve_file:
        cve_record = json.load(cve_file)
    return cve_record


@pytest.mark.parametrize(
    "start,stop",
    [
        ("3.14.0", "3.14.0a3"),
        ("3.14.0", "3.14.0b2"),
        ("3.14.0", "3.14.0rc1"),
        ("3.14.0", "3.14.0"),
        ("3.14.0", "0"),
    ],
)
def test_bad_version_range(start, stop):
    with pytest.raises(ValueError):
        cveutil.VersionRange(Version(start), Version(stop))


def test_version_range_one_from_cve():
    cve_record = cve_from_file("CVE-2026-119170")
    version = cve_record["containers"]["cna"]["affected"][0]["versions"][0]
    actual = cveutil.VersionRange.one_from_cve(version)

    assert actual == cveutil.VersionRange(Version("3.14.10"), Version("3.14.11"))


def test_version_range_one_from_cve_custom_type():
    cve_record = cve_from_file("CVE-2026-119170")
    version = cve_record["containers"]["cna"]["affected"][0]["versions"][0]
    actual = cveutil.VersionRange.one_from_cve(version, CustomVersion)

    assert actual == cveutil.VersionRange(Version("3.14.10"), Version("3.14.11"))
    assert isinstance(actual.start, CustomVersion)
    assert isinstance(actual.stop, CustomVersion)


def test_version_range_one_from_cve_less_than_equal():
    with pytest.raises(NotImplementedError):
        cveutil.VersionRange.one_from_cve(
            {
                "version": "0",
                "lessThanEqual": "3.10.1",
                "status": "affected",
            }
        )


def test_version_range_iter_from_cve_none():
    assert list(cveutil.VersionRange.iter_from_cve({})) == []


def test_version_range_iter_from_cve_one():
    cve_record = cve_from_file("CVE-2026-119170")
    assert list(cveutil.VersionRange.iter_from_cve(cve_record)) == [
        cveutil.VersionRange(Version("3.14.10"), Version("3.14.11")),
    ]


def test_version_range_iter_from_cve_many():
    cve_record = cve_from_file("CVE-2026-9669")
    assert list(cveutil.VersionRange.iter_from_cve(cve_record)) == [
        cveutil.VersionRange(Version("0"), Version("3.10.21")),
        cveutil.VersionRange(Version("3.11.0"), Version("3.11.16")),
        cveutil.VersionRange(Version("3.12.0"), Version("3.12.14")),
        cveutil.VersionRange(Version("3.13.0"), Version("3.13.14")),
        cveutil.VersionRange(Version("3.14.0"), Version("3.14.6")),
        cveutil.VersionRange(Version("3.15.0a1"), Version("3.15.0b3")),
    ]


def test_version_range_iter_from_cve_custom_type():
    cve_record = cve_from_file("CVE-2026-9669")

    actual = list(cveutil.VersionRange.iter_from_cve(cve_record, vtype=CustomVersion))

    assert actual, "no VersionRanges yielded"
    for vrange in actual:
        assert isinstance(vrange.start, CustomVersion)
        assert isinstance(vrange.stop, CustomVersion)


def test_version_range_iter_from_cve_no_product_match():
    cve_record = cve_from_file("CVE-2026-9669")
    assert list(cveutil.VersionRange.iter_from_cve(cve_record, "NoProduct")) == []


@pytest.mark.parametrize(
    "start,stop,status",
    [
        ("0", "3.10.22", "affected"),
        ("0", "3.14.10", "unaffected"),
        ("3.14.10", "3.14.11", "affected"),
    ],
)
def test_version_range_to_cve(start, stop, status):
    vrange = cveutil.VersionRange(
        CustomVersion(start), CustomVersion(stop), status=status
    )

    assert vrange.to_cve() == {
        "version": start,
        "lessThan": stop,
        "status": status,
        "versionType": "python",
    }


@pytest.mark.parametrize(
    "kwargs",
    [
        {"start": Version("3.12.0")},
        {"stop": Version("3.14.1")},
        {"start": Version("3.14.10"), "stop": Version("3.14.11")},
    ],
)
def test_version_range_narrow_ok(kwargs):
    orig_start = Version("3.10.0")
    orig_stop = Version("3.15.0")

    actual = cveutil.VersionRange(orig_start, orig_stop).narrow(**kwargs)

    assert actual.start == kwargs.get("start", orig_start)
    assert actual.stop == kwargs.get("stop", orig_stop)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"start": Version("3.13.0")},
        {"stop": Version("3.14.4")},
        {"start": Version("3.12.10"), "stop": Version("3.14.0")},
        {"start": Version("3.13.2"), "stop": Version("3.14.10")},
    ],
)
def test_version_range_narrow_widens(kwargs):
    vrange = cveutil.VersionRange(Version("3.13.1"), Version("3.14.0"))
    with pytest.raises(ValueError):
        vrange.narrow(**kwargs)


@pytest.mark.parametrize(
    "version_pairs",
    [
        [],
        [("0", "3.16.0")],
        [("0", "3.12.12"), ("3.13.0", "3.13.3"), ("3.14.0a1", "3.14.0a3")],
    ],
)
def test_update_product_versions(version_pairs):
    vranges = [
        cveutil.VersionRange(Version(start), Version(stop))
        for start, stop in version_pairs
    ]
    cve_record = cve_from_file("CVE-2026-119170")

    cveutil.update_product_versions(cve_record, list(vranges))

    product = None
    for product in cve_record["containers"]["cna"]["affected"]:
        actual = product["versions"]
        assert len(actual) == len(vranges)
        for act_range, exp_range in zip(actual, vranges):
            assert act_range == {
                "version": str(exp_range.start),
                "lessThan": str(exp_range.stop),
                "status": exp_range.status,
                "versionType": exp_range.version_type,
            }
    assert product is not None
