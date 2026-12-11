"""
Script for keeping CVE 'affected' versions up-to-date with CPython backports

Requires the following environment variables:
* CPYTHON_REPO:     Path to a local checkout of a CPython repository.
* GH_API_TOKEN:     API token with read permissions for the 'python/cpython' repo.
* CVE_API_TOKEN:    API token for CVE services.
* CVE_USERNAME:     Username for CVE services.
* CVE_ENV:          CVE services environment. Defaults to 'prod', but can be 'test'.
                    Note that the 'CVE_API_TOKEN' is different between environments.
* DRY_RUN:          This value must be set to '0' for updates to persist to CVE services.
"""

import copy
import dataclasses
import datetime
import itertools
import os
import re
import subprocess
import typing
from collections import abc

import urllib3
from cvelib.cve_api import CveApi
from github import Auth as GitHubAuth
from github import Github
from packaging.version import Version as PackagingVersion

from . import cveutil, sentry

AffectedVersion: typing.TypeAlias = str
CveAffectedVersionPair: typing.TypeAlias = tuple[AffectedVersion, AffectedVersion]
CveAffectedVersionPairs: typing.TypeAlias = list[CveAffectedVersionPair]
CveRecord: typing.TypeAlias = dict[str, typing.Any]
GitCommitSha: typing.TypeAlias = str


def check_git(cmd: list[str]) -> subprocess.CompletedProcess:
    """Run a Git subprocess and get output"""
    return subprocess.run(cmd, check=True, encoding="utf-8", stdout=subprocess.PIPE)


class CPythonVersion(PackagingVersion):
    """A packaging.version.Version for CPython releases

    This class provides methods to do version math following the CPython
    release process. PEP 602 talks about "feature versions" (3.X.0) and
    "releases" (everything associated with 3.X) so these methods follow
    that naming.
    """

    @classmethod
    def from_git_tag(cls, tag: str) -> "CPythonVersion | None":
        """Parse a release from a Git tag string

        Returns None if the tag does not represent a single 3.X.Y release.
        """
        version = cls(tag.removeprefix("v").removesuffix("\n"))
        # Don't return "branch tags" like '3.N' - we never want to use those.
        return None if len(version.release) < 3 else version

    @classmethod
    def from_git(
        cls, commit_ish: str, git_dir: os.PathLike | None = None
    ) -> "CPythonVersion":
        """Return the earliest release that includes a CPython Git commit"""
        if git_dir is None:
            git_dir = os.environ["CPYTHON_REPO"]
        tag_proc = check_git(
            ["git", "-C", str(git_dir), "tag", "--contains", commit_ish],
        )
        tags = tag_proc.stdout.splitlines()
        try:
            # Find the earliest release that includes this commit.
            first_release = min(v for tag in tags if (v := cls.from_git_tag(tag)))
        except ValueError:
            # This commit hasn't been in any release yet.
            # Find the last release and assume it will be in the next one.
            desc_proc = check_git(
                [
                    "git",
                    "-C",
                    str(git_dir),
                    "describe",
                    "--tags",
                    "--abbrev=0",
                    "--",
                    commit_ish,
                ],
            )
            first_release = cls.from_git_tag(desc_proc.stdout).next_release()
        return first_release

    def feature_version(self) -> tuple[int, int]:
        """Return this release's feature version as a 2-tuple"""
        return self.release[:2]

    def first_feature_version(self) -> "CPythonVersion":
        """Return the first feature version for this CPython release

        If this is a 3.X.0 prerelease, return the a1 release.
        Otherwise return the 3.X.0 release.
        """
        *featver, last = self.release
        pre = ("a", 1) if self.is_prerelease and last == 0 else None
        return self.from_parts(release=(*featver, 0), pre=pre)

    def next_feature_version(self) -> "CPythonVersion":
        """Return the next feature version of CPython after this release"""
        v0, v1, *_ = self.release
        return self.from_parts(release=(v0, v1 + 1, 0))

    def next_release(self) -> "CPythonVersion":
        """Return the next release of CPython after this one

        Increment the last component, whether that's a prerelease or point
        version.
        """
        if self.is_prerelease:
            release = self.release
            pre_type, pre_v = self.pre
            pre = (pre_type, pre_v + 1)
        else:
            *featver, last = self.release
            release = (*featver, last + 1)
            pre = None
        return self.from_parts(release=release, pre=pre)


def first_release_per_feature_version(
    vseq: abc.Iterable[CPythonVersion],
) -> abc.Iterator[CPythonVersion]:
    """Limit CPython releases to the first per feature version

    Given an iterable of CPython releases, this filters it to only yield the
    earliest release per feature version.
    """
    last_feature_version = ()
    for version in sorted(vseq):
        this_feature_version = version.feature_version()
        if this_feature_version != last_feature_version:
            yield version
            last_feature_version = this_feature_version


def get_merged_commit_shas_for_issue(
    gh_api: Github, gh_issue_number: int
) -> set[GitCommitSha]:
    """
    Gets a set of all git commit SHAs that have been merged for a given GitHub issue.
    This function relies on Bedevere's specific format for including referenced pull requests.
    """
    gh_repo = gh_api.get_repo(
        full_name_or_id="python/cpython",
        lazy=True,  # Don't request the repo to avoid an API call.
    )

    # If the necessary metadata from bedevere isn't in
    # the issue then we give up. This metadata should always be there.
    body = gh_repo.get_issue(gh_issue_number).body
    gh_linked_prs_start = body.find("<!-- gh-linked-prs -->")
    gh_linked_prs_end = body.find("<!-- /gh-linked-prs -->")
    if gh_linked_prs_start == -1 or gh_linked_prs_end == -1:
        linked_prs_numbers = []
    else:
        linked_prs_body = body[gh_linked_prs_start:gh_linked_prs_end]
        linked_prs_numbers = map(int, re.findall(r"\* gh-([0-9]+)", linked_prs_body))

    # Now we figure out which PRs are merged and what their commit SHAs are.
    commit_shas = set()
    for linked_pr_number in linked_prs_numbers:
        if commit_sha := get_merged_commit_shas_for_pr(gh_api, linked_pr_number):
            commit_shas.add(commit_sha)

    return commit_shas


def get_merged_commit_shas_for_pr(gh_api: Github, pr_number: int) -> str | None:
    gh_repo = gh_api.get_repo(
        full_name_or_id="python/cpython",
        lazy=True,  # Don't request the repo to avoid an API call.
    )

    # Some git commit SHAs that aren't part of a vuln fix, instead
    # they're things like additional tests, etc. We want to ignore those to
    # avoid giving a "fixed" version that's beyond where the actual fix is.
    ignored_commit_shas = {
        "10e9bb13b8dcaa414645b9bd10718d8f7179e82b",
    }

    gh_pr = gh_repo.get_pull(pr_number)
    if (
        gh_pr.merged
        and gh_pr.merge_commit_sha
        and gh_pr.merge_commit_sha not in ignored_commit_shas
    ):
        return gh_pr.merge_commit_sha
    return None


def update_version_ranges_with_fixes(
    ranges: abc.Iterable[cveutil.VersionRange[CPythonVersion]],
    commit_shas: abc.Iterable[GitCommitSha],
    cpython_repo: os.PathLike,
) -> abc.Iterator[cveutil.VersionRange[CPythonVersion]]:
    """Generate new affected version ranges ending at Git fix commits

    Given commit SHAs with fixes for a CVE, this function maps those to
    CPython releases, then generates a new set of version ranges based on
    those. For example, a newly published CVE typically has:

      affected: 0 < 3.16.0a1

    This function generates new ranges like:

      affected: 0 < 3.13.13
      affected: 3.14.0 < 3.14.10
      affected: 3.15.0 < 3.15.5
      …

    The function avoids losing information from the CVE: it does not change
    any given range starts. It will raise ValueError if it thinks a
    range's fix is *later* than what's already there. If it doesn't find a fix
    for a given range, it will pass that through unchanged. In the case where
    this script has previously updated a CVE and nothing has changed since,
    it should generate a sequence that's equal to `ranges`.
    """
    fixed_versions = first_release_per_feature_version(
        CPythonVersion.from_git(sha, cpython_repo) for sha in commit_shas
    )
    for vrange, fixver in itertools.zip_longest(ranges, fixed_versions):
        if fixver is None:
            # No more fixes - just yield the rest of the CVE ranges unchanged.
            last_range = copy.copy(vrange)
        elif vrange is None:
            # We're synthesizing a new version range from a fix.
            # Start from the feature version following the last fix.
            try:
                start = last_range.stop.next_feature_version()
            except NameError:
                # There is no last fix. Start from the very beginning.
                start = CPythonVersion("0")
            # If the fixed version is a prerelease, we can wind back to a1.
            start = min(start, fixver.first_feature_version())
            # If there was never a vulnerable release, there's no range to report.
            if start == fixver:
                continue
            last_range = cveutil.VersionRange(start, fixver)
        else:
            last_range = vrange.narrow(stop=fixver)
        yield last_range


def get_published_cves_for_cpython(cve_api: CveApi) -> dict[str, CveRecord]:
    # Iterate over the list of published CVEs
    cves = {}
    for cve_ref in cve_api.list_cves(state="PUBLISHED"):
        cve_id = cve_ref["cve_id"]
        cve_record = cve_api.show_cve_record(cve_id)

        # Skip non-CPython CVEs
        if not any(
            affected["product"] == "CPython"
            for affected in cve_record["containers"]["cna"]["affected"]
        ):
            continue

        cves[cve_id] = cve_record
    return cves


def get_cve_gh_issues_and_commit_shas(
    cve_record: CveRecord,
) -> tuple[list[int], set[GitCommitSha]]:
    # Only used for raising errors.
    cve_id = cve_record["cveMetadata"]["cveId"]

    # Find the 'issue-tracking' reference which we'll use to
    # gather the list of pull requests.
    gh_issue_url_re = re.compile(
        r"^https://github\.com/python/cpython/issues?/([0-9]+)$"
    )
    gh_issue_numbers = []

    # Also find all currently referenced patches.
    gh_commit_url_re = re.compile(
        r"^https://github\.com/python/cpython/commit/([a-f0-9]{40,})$"
    )
    cve_reference_commit_shas = set()

    for ref in cve_record["containers"]["cna"]["references"]:
        # There must be exactly one GitHub issue per CVE.
        if "issue-tracking" in ref.get("tags", []) and (
            match := gh_issue_url_re.match(ref["url"])
        ):
            gh_issue_numbers.append(int(match.group(1)))

        # There can be many patches referenced in a CVE.
        if ref.get("tags") == ["patch"] and (
            match := gh_commit_url_re.match(ref["url"])
        ):
            cve_reference_commit_shas.add(match.group(1))

    if not gh_issue_numbers and not cve_reference_commit_shas:
        print(f"Couldn't find GitHub tracking issue(s) for {cve_id}")

    return gh_issue_numbers, cve_reference_commit_shas


def main(
    cve_api: CveApi | None = None,
    gh_api: Github | None = None,
):
    # Configuration
    CPYTHON_REPO = os.environ["CPYTHON_REPO"]
    DRY_RUN = bool("DRY_RUN" in os.environ)

    # Services
    if cve_api is None:
        cve_api = cveutil.client_from_env()
    if gh_api is None:
        gh_api = Github(auth=GitHubAuth.Token(os.environ["GH_API_TOKEN"]))

    if DRY_RUN:
        print("Script is in dry-run mode, updates won't be persisted to CVE services.")

    cves = get_published_cves_for_cpython(cve_api)
    for cve_id, cve_record in sorted(cves.items(), reverse=True):
        updated_cve = False

        # Find the expected GitHub issue from the CVE.
        gh_issue_numbers, cve_commit_shas = get_cve_gh_issues_and_commit_shas(
            cve_record
        )
        if not gh_issue_numbers and not cve_commit_shas:
            continue

        # Get all fix commit SHAs
        if gh_issue_numbers:
            gh_commit_shas = set()
            for gh_issue_number in gh_issue_numbers:
                gh_commit_shas = get_merged_commit_shas_for_issue(
                    gh_api, gh_issue_number
                )

                # Figure out which commit SHAs aren't already referenced
                # and add them to the list of references.
                for commit_sha in sorted(gh_commit_shas):
                    if commit_sha not in cve_commit_shas:
                        cve_record["containers"]["cna"]["references"].append(
                            {
                                "tags": ["patch"],
                                "url": f"https://github.com/python/cpython/commit/{commit_sha}",
                            }
                        )
                        print(
                            f"Added reference to {cve_id} for commit SHA {commit_sha}"
                        )
                        updated_cve = True

                gh_commit_shas |= cve_commit_shas

        # If there aren't any GitHub issues to discover we go with what CVE has.
        else:
            gh_commit_shas = cve_commit_shas

        # Create the expected affected versions and actual to compare.
        cve_version_ranges = list(
            cveutil.VersionRange.iter_from_cve(cve_record, vtype=CPythonVersion)
        )
        try:
            expected_version_ranges = list(
                update_version_ranges_with_fixes(
                    cve_version_ranges, gh_commit_shas, CPYTHON_REPO
                )
            )
        except ValueError as err:
            print(
                f"ERROR: failed to calculate new version ranges for {cve_id}:"
                f" {err} - will not update CVE"
            )
            continue

        if cve_version_ranges != expected_version_ranges:
            cveutil.update_product_versions(cve_record, expected_version_ranges)
            updated_cve = True

        if updated_cve:
            if not DRY_RUN:
                cve_api.update_published(
                    cve_id=cve_id, cve_json=cve_record, validate=True
                )
        else:
            print(f"{cve_id} is up-to-date with GitHub metadata")


if __name__ == "__main__":
    sentry.init_sentry()
    with sentry.cron("psf-cna-sync-cve"):
        main()
