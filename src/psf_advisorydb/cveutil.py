"""Utility functions for cvelib"""

import os
from collections import abc
from dataclasses import dataclass
from typing import Generic, Literal, Type, TypeVar

from cvelib import cve_api
from packaging.version import Version as PackagingVersion

JSONAny = None | bool | float | str | list["JSONAny"] | "JSONObject"
JSONObject = dict[str, "JSONAny"]
VT = TypeVar("VT", bound=PackagingVersion)


@dataclass
class VersionRange(Generic[VT]):
    """Structured dataclass to read and write CVE version ranges

    This currently only supports ranges with `lessThan` because that's all
    the tooling needs.
    """

    start: VT
    stop: VT
    op: Literal["lessThan"] = "lessThan"
    status: str = "affected"
    version_type: str = "python"

    def __post_init__(self):
        if self.start >= self.stop:
            raise ValueError(f"invalid version range: {self.start} ≮ {self.stop}")

    @classmethod
    def one_from_cve(cls, record: JSONObject, vtype: Type[VT] = PackagingVersion):
        """Parse one CVE version range into a VersionRange"""
        try:
            stop = vtype(record["lessThan"])
        except KeyError:
            raise NotImplementedError("only supports lessThan CVE ranges") from None
        start = vtype(record["version"])
        return cls(start, stop, "lessThan", record["status"], record["versionType"])

    @classmethod
    def iter_from_cve(
        cls,
        record: JSONObject,
        prod_name: str = "CPython",
        vtype: Type[VT] = PackagingVersion,
    ):
        """Iterate VersionRanges from a CVE affected the named product"""
        try:
            products = record["containers"]["cna"]["affected"]
        except KeyError:
            return
        for product in products:
            if product.get("product") == prod_name:
                for version in product.get("versions", ()):
                    yield cls.one_from_cve(version, vtype)

    def to_cve(self) -> JSONObject:
        """Return a dictionary representing this version range in CVE format"""
        return {
            "version": str(self.start),
            self.op: str(self.stop),
            "status": self.status,
            "versionType": self.version_type,
        }

    def narrow(
        self, start: VT | None = None, stop: VT | None = None
    ) -> "VersionRange[VT]":
        """Return a new VersionRange that must be narrower

        Raises ValueError if `start` is before `self.start` or `stop` is
        after `self.stop`. Otherwise returns a new VersionRange based on
        this one with the given `start` and/or `stop`.
        """
        if start is None:
            start = self.start
        elif start < self.start:
            raise ValueError(f"new start {start!r} < this range's {self.start!r}")
        if stop is None:
            stop = self.stop
        elif stop > self.stop:
            raise ValueError(f"new stop {stop!r} > this range's {self.stop!r}")
        return VersionRange(start, stop, self.op, self.status, self.version_type)


def update_product_versions(
    cve_record: JSONObject,
    version_ranges: abc.Sequence[VersionRange],
    prod_name: str = "CPython",
) -> None:
    """Update a CVE record with the given VersionRanges for the named product"""
    for product in cve_record["containers"]["cna"]["affected"]:
        if product.get("product") == prod_name:
            product["versions"] = [vr.to_cve() for vr in version_ranges]


def client_from_env() -> cve_api.CveApi:
    return cve_api.CveApi(
        org=os.environ.get("CVE_ORG", "PSF"),
        username=os.environ["CVE_USERNAME"],
        api_key=os.environ["CVE_API_TOKEN"],
        env=os.environ.get("CVE_ENV", "prod"),
    )
