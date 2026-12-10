#!/usr/bin/env python3
# Copyright (c) 2026 Pyry Haulos
#
# This software is released under the MIT License.
# https://opensource.org/licenses/MIT

"""Check vendored dependencies for known security vulnerabilities.

Reads the VERSION file from the vendored htmx directory, queries the OSV
vulnerability database (https://osv.dev) for known vulnerabilities affecting
the vendored version, and checks for newer versions.  See
spec/local-ci-runner.md for why OSV is used rather than the GitHub API.

Fails CI if the vendored version has a known security advisory, or if any
check (advisory lookup, latest version lookup) cannot be completed.  Transient
network failures are retried with exponential backoff before the check fails.

Run as a module so the bundled ``airut`` package resolves instead of the
``scripts/airut.py`` entry-point module:

    uv run python -m scripts.check_vendor_security
"""

import http.client
import json
import sys
from typing import cast
from urllib.request import Request

from scripts.update_vendor import PACKAGES as _PACKAGES
from scripts.update_vendor import VERSION_FILE, parse_version_file

from airut.http import urlopen_with_retry


# OSV query API: returns the vulnerabilities affecting one package version.
_OSV_QUERY_URL = "https://api.osv.dev/v1/query"

# Human-readable page for an OSV vulnerability ID.
_OSV_VULN_URL = "https://osv.dev/vulnerability/{id}"

# Upper bound on OSV result pages, so a misbehaving server that keeps
# returning a next_page_token fails the check instead of looping forever.
_OSV_MAX_PAGES = 20

# Errors a lookup can raise once retries are exhausted: transport failures
# (URLError, TimeoutError, ...), malformed responses, and invalid payloads.
_LOOKUP_ERRORS = (OSError, http.client.HTTPException, ValueError)


def _osv_query(payload: dict[str, object]) -> dict[str, object]:
    """POST a query to the OSV API.

    Transient failures (connection errors, timeouts, 429/5xx) are
    retried with exponential backoff before the error propagates.

    Args:
        payload: The JSON query body.

    Returns:
        Parsed JSON response object.

    Raises:
        OSError: If the request fails after retries are exhausted.
        http.client.HTTPException: If the response is malformed.
        ValueError: If the response body is not a JSON object.
    """
    request = Request(
        _OSV_QUERY_URL,
        data=json.dumps(payload).encode(),
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    with urlopen_with_retry(request, timeout=30) as response:
        data = json.loads(response.read())
    if not isinstance(data, dict):
        msg = "Unexpected OSV API response"
        raise ValueError(msg)
    return cast(dict[str, object], data)


def check_advisories(
    npm_package: str, vendored_version: str
) -> list[dict[str, str]]:
    """Check if a vendored version has known security advisories.

    OSV matches the version against each advisory's affected ranges
    server-side, so every returned vulnerability affects the version.
    Withdrawn advisories are ignored.

    Args:
        npm_package: The npm package name (e.g., "htmx.org").
        vendored_version: The vendored version string.

    Returns:
        List of advisory dicts with 'id', 'severity', 'summary', and
        'url'.

    Raises:
        OSError: If the request fails after retries are exhausted.
        http.client.HTTPException: If the response is malformed.
        ValueError: If the response does not have the expected shape or
            pagination does not terminate.
    """
    query: dict[str, object] = {
        "package": {"name": npm_package, "ecosystem": "npm"},
        "version": vendored_version,
    }
    affected: list[dict[str, str]] = []
    for _ in range(_OSV_MAX_PAGES):
        response = _osv_query(query)
        vulns = response.get("vulns", [])
        if not isinstance(vulns, list):
            msg = f"Unexpected OSV vulns list for {npm_package}"
            raise ValueError(msg)
        for item in cast(list[object], vulns):
            if not isinstance(item, dict):
                msg = f"Unexpected OSV vulnerability entry for {npm_package}"
                raise ValueError(msg)
            vuln = cast(dict[str, object], item)
            if vuln.get("withdrawn"):
                continue
            vuln_id = vuln.get("id")
            if not isinstance(vuln_id, str) or not vuln_id:
                msg = f"OSV vulnerability without id for {npm_package}"
                raise ValueError(msg)
            affected.append(
                {
                    "id": vuln_id,
                    "severity": _severity(vuln),
                    "summary": str(vuln.get("summary", "")),
                    "url": _OSV_VULN_URL.format(id=vuln_id),
                }
            )
        page_token = response.get("next_page_token")
        if not page_token:
            return affected
        query = {**query, "page_token": page_token}
    msg = f"OSV returned more than {_OSV_MAX_PAGES} pages for {npm_package}"
    raise ValueError(msg)


def _severity(vuln: dict[str, object]) -> str:
    """Return the advisory severity label of an OSV vulnerability.

    GitHub advisories carry a qualitative label (e.g. ``MODERATE``) in
    ``database_specific.severity``; the OSV schema itself only has CVSS
    vectors.

    Args:
        vuln: An OSV vulnerability record.

    Returns:
        Lowercase severity label, or ``"unknown"`` if absent.
    """
    db_specific = vuln.get("database_specific")
    if isinstance(db_specific, dict):
        severity = cast(dict[str, object], db_specific).get("severity")
        if isinstance(severity, str) and severity:
            return severity.lower()
    return "unknown"


def _parse_version(version: str) -> tuple[int, ...] | None:
    """Parse a version string into a tuple of integers.

    Args:
        version: Version string like "2.0.8".

    Returns:
        Tuple of integers, or None if parsing fails.
    """
    try:
        return tuple(int(p) for p in version.split("."))
    except ValueError:
        return None


def get_latest_version(npm_package: str) -> str:
    """Get the latest version of an npm package from the npm registry.

    Transient failures (connection errors, timeouts, 429/5xx) are
    retried with exponential backoff before giving up.

    Args:
        npm_package: The npm package name (e.g., "htmx.org").

    Returns:
        Version string.

    Raises:
        OSError: If the request fails after retries are exhausted.
        http.client.HTTPException: If the response is malformed.
        ValueError: If the response body is not valid JSON or carries no
            version string.
    """
    url = f"https://registry.npmjs.org/{npm_package}/latest"
    request = Request(url, headers={"Accept": "application/json"})
    with urlopen_with_retry(request, timeout=30) as response:
        data = json.loads(response.read())
    msg = f"npm registry response for {npm_package} has no version"
    if not isinstance(data, dict):
        raise ValueError(msg)
    pkg = cast(dict[str, object], data)
    version = pkg.get("version")
    if not isinstance(version, str):
        raise ValueError(msg)
    return version


def main() -> int:
    """Run vendor security checks.

    Returns:
        0 if no vulnerabilities found, 1 if vulnerabilities exist or a
        check could not be completed.
    """
    if not VERSION_FILE.exists():
        print(f"ERROR: {VERSION_FILE} not found")
        return 1

    versions = parse_version_file(VERSION_FILE)
    if not versions:
        print(f"ERROR: No versions found in {VERSION_FILE}")
        return 1

    has_vulnerability = False
    warnings: list[str] = []

    for name, info in _PACKAGES.items():
        version = versions.get(name)
        if version is None:
            print(f"WARNING: {name} not found in {VERSION_FILE}")
            continue

        # Check for security advisories — must succeed or CI fails
        try:
            advisories = check_advisories(info["npm_package"], version)
        except _LOOKUP_ERRORS as e:
            print(
                f"ERROR: Could not check advisories for {name}: "
                f"{type(e).__name__}: {e}"
            )
            return 1

        if advisories:
            has_vulnerability = True
            for adv in advisories:
                print(
                    f"VULNERABLE: {name} {version} — "
                    f"{adv['id']} ({adv['severity']}): "
                    f"{adv['summary']}"
                )
                print(f"  Details: {adv['url']}")

        # Check for newer versions — must succeed or CI fails
        try:
            latest = get_latest_version(info["npm_package"])
        except _LOOKUP_ERRORS as e:
            print(
                f"ERROR: Could not check latest version for {name}: "
                f"{type(e).__name__}: {e}"
            )
            return 1
        if latest != version:
            latest_tuple = _parse_version(latest)
            current_tuple = _parse_version(version)
            if (
                latest_tuple is not None
                and current_tuple is not None
                and latest_tuple > current_tuple
            ):
                warnings.append(
                    f"UPDATE: {name} {version} → {latest} available"
                )

    # Print warnings (non-fatal)
    for warning in warnings:
        print(warning)

    if has_vulnerability:
        print("\nVendored dependencies have known vulnerabilities!")
        print("Run: uv run python scripts/update_vendor.py")
        return 1

    if not warnings:
        print("All vendored dependencies are up to date and secure.")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
