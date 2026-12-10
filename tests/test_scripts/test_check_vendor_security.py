# Copyright (c) 2026 Pyry Haulos
#
# This software is released under the MIT License.
# https://opensource.org/licenses/MIT

"""Tests for scripts/check_vendor_security.py."""

import http.client
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.error import URLError

import pytest
import scripts.check_vendor_security as check_vendor_security


def _mock_cm_response(data: bytes) -> MagicMock:
    """Create a context-manager response mock returning ``data`` on read."""
    resp = MagicMock()
    resp.read.return_value = data
    resp.__enter__ = MagicMock(return_value=resp)
    resp.__exit__ = MagicMock(return_value=False)
    return resp


class TestParseVersionFile:
    """Tests for parse_version_file."""

    def test_parses_valid_file(self, tmp_path: Path) -> None:
        """Parses a valid VERSION file."""
        version_file = tmp_path / "VERSION"
        version_file.write_text("htmx 2.0.8\nhtmx-ext-sse 2.2.4\n")
        result = check_vendor_security.parse_version_file(version_file)
        assert result == {"htmx": "2.0.8", "htmx-ext-sse": "2.2.4"}

    def test_skips_blank_lines_and_comments(self, tmp_path: Path) -> None:
        """Skips blank lines and comments."""
        version_file = tmp_path / "VERSION"
        version_file.write_text("# comment\n\nhtmx 2.0.8\n")
        result = check_vendor_security.parse_version_file(version_file)
        assert result == {"htmx": "2.0.8"}

    def test_empty_file(self, tmp_path: Path) -> None:
        """Returns empty dict for empty file."""
        version_file = tmp_path / "VERSION"
        version_file.write_text("")
        result = check_vendor_security.parse_version_file(version_file)
        assert result == {}

    def test_malformed_lines_ignored(self, tmp_path: Path) -> None:
        """Lines without exactly two parts are ignored."""
        version_file = tmp_path / "VERSION"
        version_file.write_text("htmx 2.0.8\nbadline\na b c\n")
        result = check_vendor_security.parse_version_file(version_file)
        assert result == {"htmx": "2.0.8"}


class TestParseVersion:
    """Tests for _parse_version."""

    def test_parses_semver(self) -> None:
        """Parses a standard semver string."""
        assert check_vendor_security._parse_version("2.0.8") == (2, 0, 8)

    def test_parses_two_part(self) -> None:
        """Parses a two-part version."""
        assert check_vendor_security._parse_version("2.0") == (2, 0)

    def test_returns_none_for_invalid(self) -> None:
        """Returns None for non-numeric version."""
        assert check_vendor_security._parse_version("abc") is None


def _osv_vuln(
    vuln_id: str = "GHSA-test-1234-abcd",
    severity: str | None = "HIGH",
    **extra: object,
) -> dict[str, object]:
    """Build a minimal OSV vulnerability record."""
    vuln: dict[str, object] = {"id": vuln_id, "summary": "XSS in htmx"}
    if severity is not None:
        vuln["database_specific"] = {"severity": severity}
    vuln.update(extra)
    return vuln


class TestCheckAdvisories:
    """Tests for check_advisories."""

    def test_queries_osv_for_package_version(self) -> None:
        """Queries OSV with the npm package name and vendored version."""
        with patch(
            "scripts.check_vendor_security._osv_query",
            return_value={},
        ) as mock_query:
            result = check_vendor_security.check_advisories("htmx.org", "2.0.8")

        assert result == []
        mock_query.assert_called_once_with(
            {
                "package": {"name": "htmx.org", "ecosystem": "npm"},
                "version": "2.0.8",
            }
        )

    def test_returns_affecting_vulnerabilities(self) -> None:
        """Returns every vulnerability OSV reports for the version."""
        with patch(
            "scripts.check_vendor_security._osv_query",
            return_value={"vulns": [_osv_vuln()]},
        ):
            result = check_vendor_security.check_advisories("htmx.org", "2.0.8")

        assert result == [
            {
                "id": "GHSA-test-1234-abcd",
                "severity": "high",
                "summary": "XSS in htmx",
                "url": "https://osv.dev/vulnerability/GHSA-test-1234-abcd",
            }
        ]

    def test_severity_unknown_without_database_specific(self) -> None:
        """Severity falls back to 'unknown' when no label is present."""
        vulns = [
            _osv_vuln("GHSA-a", severity=None),
            _osv_vuln("GHSA-b", severity=None, database_specific="bad"),
            _osv_vuln("GHSA-c", severity=""),
        ]
        with patch(
            "scripts.check_vendor_security._osv_query",
            return_value={"vulns": vulns},
        ):
            result = check_vendor_security.check_advisories("htmx.org", "2.0.8")

        assert [r["severity"] for r in result] == ["unknown"] * 3

    def test_skips_withdrawn_vulnerabilities(self) -> None:
        """Withdrawn advisories do not fail the check."""
        with patch(
            "scripts.check_vendor_security._osv_query",
            return_value={
                "vulns": [_osv_vuln(withdrawn="2026-01-01T00:00:00Z")]
            },
        ):
            result = check_vendor_security.check_advisories("htmx.org", "2.0.8")

        assert result == []

    def test_follows_pagination(self) -> None:
        """Fetches every page while OSV returns a next_page_token."""
        pages = [
            {"vulns": [_osv_vuln("GHSA-a")], "next_page_token": "tok"},
            {"vulns": [_osv_vuln("GHSA-b")]},
        ]
        with patch(
            "scripts.check_vendor_security._osv_query",
            side_effect=pages,
        ) as mock_query:
            result = check_vendor_security.check_advisories("htmx.org", "2.0.8")

        assert [r["id"] for r in result] == ["GHSA-a", "GHSA-b"]
        second_query = mock_query.call_args_list[1].args[0]
        assert second_query["page_token"] == "tok"
        assert second_query["version"] == "2.0.8"

    def test_raises_on_non_list_vulns(self) -> None:
        """Raises ValueError when vulns is not a list."""
        with (
            patch(
                "scripts.check_vendor_security._osv_query",
                return_value={"vulns": "bad"},
            ),
            pytest.raises(ValueError, match="Unexpected OSV vulns list"),
        ):
            check_vendor_security.check_advisories("htmx.org", "2.0.8")

    def test_raises_on_non_dict_vuln(self) -> None:
        """Raises ValueError rather than silently skipping bad entries."""
        with (
            patch(
                "scripts.check_vendor_security._osv_query",
                return_value={"vulns": ["not a dict"]},
            ),
            pytest.raises(ValueError, match="Unexpected OSV vulnerability"),
        ):
            check_vendor_security.check_advisories("htmx.org", "2.0.8")

    def test_raises_on_vuln_without_id(self) -> None:
        """A record without an id is malformed, not reported as unknown."""
        with (
            patch(
                "scripts.check_vendor_security._osv_query",
                return_value={"vulns": [{"summary": "no id"}]},
            ),
            pytest.raises(ValueError, match="without id"),
        ):
            check_vendor_security.check_advisories("htmx.org", "2.0.8")

    def test_raises_when_pagination_does_not_end(self) -> None:
        """Stops after a bounded number of pages and fails closed."""
        with (
            patch(
                "scripts.check_vendor_security._osv_query",
                return_value={"vulns": [], "next_page_token": "again"},
            ) as mock_query,
            pytest.raises(ValueError, match="more than 20 pages"),
        ):
            check_vendor_security.check_advisories("htmx.org", "2.0.8")

        assert mock_query.call_count == 20


class TestOsvQuery:
    """Tests for _osv_query."""

    def test_posts_json_query(self) -> None:
        """POSTs the payload as JSON and parses the response."""
        with patch(
            "scripts.check_vendor_security.urlopen_with_retry"
        ) as mock_open:
            mock_response = mock_open.return_value.__enter__.return_value
            mock_response.read.return_value = b'{"vulns": []}'
            result = check_vendor_security._osv_query({"version": "2.0.8"})

        assert result == {"vulns": []}
        request = mock_open.call_args.args[0]
        assert request.full_url == "https://api.osv.dev/v1/query"
        assert request.get_method() == "POST"
        assert request.data == b'{"version": "2.0.8"}'
        assert request.get_header("Content-type") == "application/json"

    def test_raises_on_non_dict_response(self) -> None:
        """Raises ValueError when the response is not a JSON object."""
        with (
            patch(
                "scripts.check_vendor_security.urlopen_with_retry"
            ) as mock_open,
            pytest.raises(ValueError, match="Unexpected OSV API response"),
        ):
            mock_response = mock_open.return_value.__enter__.return_value
            mock_response.read.return_value = b"[]"
            check_vendor_security._osv_query({})

    def test_retries_transient_failure(self) -> None:
        """A transient network failure is retried, not propagated."""
        resp = _mock_cm_response(b"{}")
        with (
            patch(
                "airut.http.urllib.request.urlopen",
                side_effect=[URLError("timeout"), resp],
            ),
            patch("airut.http.time.sleep"),
        ):
            result = check_vendor_security._osv_query({})

        assert result == {}


class TestGetLatestVersion:
    """Tests for get_latest_version."""

    def test_returns_version_from_npm_registry(self) -> None:
        """Returns version from npm registry."""
        with patch(
            "scripts.check_vendor_security.urlopen_with_retry"
        ) as mock_open:
            mock_response = mock_open.return_value.__enter__.return_value
            mock_response.read.return_value = b'{"version": "2.0.9"}'
            result = check_vendor_security.get_latest_version("htmx.org")

        assert result == "2.0.9"

    def test_retries_transient_failure(self) -> None:
        """A transient network failure is retried, not returned as None."""
        resp = _mock_cm_response(b'{"version": "2.0.9"}')
        with (
            patch(
                "airut.http.urllib.request.urlopen",
                side_effect=[URLError("timeout"), resp],
            ),
            patch("airut.http.time.sleep"),
        ):
            result = check_vendor_security.get_latest_version("htmx.org")

        assert result == "2.0.9"

    def test_raises_on_network_failure(self) -> None:
        """Propagates the error when retries are exhausted."""
        with (
            patch(
                "scripts.check_vendor_security.urlopen_with_retry",
                side_effect=TimeoutError("The read operation timed out"),
            ),
            pytest.raises(TimeoutError),
        ):
            check_vendor_security.get_latest_version("htmx.org")

    def test_raises_on_non_dict_response(self) -> None:
        """Raises ValueError when the response is not a dict."""
        with (
            patch(
                "scripts.check_vendor_security.urlopen_with_retry"
            ) as mock_open,
            pytest.raises(ValueError, match="htmx.org has no version"),
        ):
            mock_response = mock_open.return_value.__enter__.return_value
            mock_response.read.return_value = b"[]"
            check_vendor_security.get_latest_version("htmx.org")

    def test_raises_on_non_string_version(self) -> None:
        """Raises ValueError when version field is not a string."""
        with (
            patch(
                "scripts.check_vendor_security.urlopen_with_retry"
            ) as mock_open,
            pytest.raises(ValueError, match="htmx.org has no version"),
        ):
            mock_response = mock_open.return_value.__enter__.return_value
            mock_response.read.return_value = b'{"version": 123}'
            check_vendor_security.get_latest_version("htmx.org")

    def test_raises_on_missing_version(self) -> None:
        """Raises ValueError when version field is missing."""
        with (
            patch(
                "scripts.check_vendor_security.urlopen_with_retry"
            ) as mock_open,
            pytest.raises(ValueError, match="htmx.org has no version"),
        ):
            mock_response = mock_open.return_value.__enter__.return_value
            mock_response.read.return_value = b'{"name": "htmx.org"}'
            check_vendor_security.get_latest_version("htmx.org")


class TestMain:
    """Tests for main function."""

    def test_passes_when_no_vulnerabilities(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """Returns 0 when no vulnerabilities found."""
        version_file = tmp_path / "VERSION"
        version_file.write_text("htmx 2.0.8\nhtmx-ext-sse 2.2.4\n")

        with (
            patch.object(
                check_vendor_security,
                "VERSION_FILE",
                version_file,
            ),
            patch(
                "scripts.check_vendor_security.check_advisories",
                return_value=[],
            ),
            patch(
                "scripts.check_vendor_security.get_latest_version",
                return_value="2.0.8",
            ),
        ):
            result = check_vendor_security.main()

        assert result == 0
        captured = capsys.readouterr()
        assert "up to date and secure" in captured.out

    def test_fails_on_vulnerability(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """Returns 1 when vulnerabilities are found."""
        version_file = tmp_path / "VERSION"
        version_file.write_text("htmx 2.0.8\nhtmx-ext-sse 2.2.4\n")

        advisory = {
            "id": "GHSA-test-1234-abcd",
            "severity": "high",
            "summary": "XSS vulnerability",
            "url": "https://osv.dev/vulnerability/GHSA-test-1234-abcd",
        }

        def mock_check(pkg: str, ver: str) -> list[dict[str, str]]:
            if pkg == "htmx.org":
                return [advisory]
            return []

        with (
            patch.object(
                check_vendor_security,
                "VERSION_FILE",
                version_file,
            ),
            patch(
                "scripts.check_vendor_security.check_advisories",
                side_effect=mock_check,
            ),
            patch(
                "scripts.check_vendor_security.get_latest_version",
                return_value="2.0.8",
            ),
        ):
            result = check_vendor_security.main()

        assert result == 1
        captured = capsys.readouterr()
        assert "VULNERABLE" in captured.out
        assert "GHSA-test-1234-abcd" in captured.out
        assert (
            "Details: https://osv.dev/vulnerability/GHSA-test-1234-abcd"
            in captured.out
        )

    def test_warns_on_newer_version(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """Prints update warning but returns 0."""
        version_file = tmp_path / "VERSION"
        version_file.write_text("htmx 2.0.8\nhtmx-ext-sse 2.2.4\n")

        def mock_latest(npm_package: str) -> str:
            if npm_package == "htmx.org":
                return "2.0.9"
            return "2.2.4"

        with (
            patch.object(
                check_vendor_security,
                "VERSION_FILE",
                version_file,
            ),
            patch(
                "scripts.check_vendor_security.check_advisories",
                return_value=[],
            ),
            patch(
                "scripts.check_vendor_security.get_latest_version",
                side_effect=mock_latest,
            ),
        ):
            result = check_vendor_security.main()

        assert result == 0
        captured = capsys.readouterr()
        assert "UPDATE" in captured.out
        assert "2.0.9" in captured.out

    def test_fails_when_version_file_missing(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """Returns 1 when VERSION file is missing."""
        with patch.object(
            check_vendor_security,
            "VERSION_FILE",
            tmp_path / "nonexistent",
        ):
            result = check_vendor_security.main()

        assert result == 1
        captured = capsys.readouterr()
        assert "not found" in captured.out

    def test_fails_when_version_file_empty(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """Returns 1 when VERSION file has no versions."""
        version_file = tmp_path / "VERSION"
        version_file.write_text("")

        with patch.object(
            check_vendor_security,
            "VERSION_FILE",
            version_file,
        ):
            result = check_vendor_security.main()

        assert result == 1
        captured = capsys.readouterr()
        assert "No versions found" in captured.out

    def test_warns_on_missing_package_in_version_file(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """Warns when a known package is missing from VERSION file."""
        version_file = tmp_path / "VERSION"
        version_file.write_text("htmx 2.0.8\n")

        with (
            patch.object(
                check_vendor_security,
                "VERSION_FILE",
                version_file,
            ),
            patch(
                "scripts.check_vendor_security.check_advisories",
                return_value=[],
            ),
            patch(
                "scripts.check_vendor_security.get_latest_version",
                return_value="2.0.8",
            ),
        ):
            result = check_vendor_security.main()

        assert result == 0
        captured = capsys.readouterr()
        assert "htmx-ext-sse not found" in captured.out

    def test_fails_when_latest_version_check_fails(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """Returns 1 when latest version cannot be determined."""
        version_file = tmp_path / "VERSION"
        version_file.write_text("htmx 2.0.8\nhtmx-ext-sse 2.2.4\n")

        def mock_latest(npm_package: str) -> str:
            if npm_package == "htmx-ext-sse":
                msg = "npm registry response for htmx-ext-sse has no version"
                raise ValueError(msg)
            return "2.0.8"

        with (
            patch.object(
                check_vendor_security,
                "VERSION_FILE",
                version_file,
            ),
            patch(
                "scripts.check_vendor_security.check_advisories",
                return_value=[],
            ),
            patch(
                "scripts.check_vendor_security.get_latest_version",
                side_effect=mock_latest,
            ),
        ):
            result = check_vendor_security.main()

        assert result == 1
        captured = capsys.readouterr()
        assert "Could not check latest version" in captured.out
        assert "htmx-ext-sse has no version" in captured.out

    def test_fails_on_advisory_check_network_failure(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """Returns 1 when advisory check network request fails."""
        version_file = tmp_path / "VERSION"
        version_file.write_text("htmx 2.0.8\nhtmx-ext-sse 2.2.4\n")

        with (
            patch.object(
                check_vendor_security,
                "VERSION_FILE",
                version_file,
            ),
            patch(
                "scripts.check_vendor_security.check_advisories",
                side_effect=URLError("connection refused"),
            ),
        ):
            result = check_vendor_security.main()

        assert result == 1
        captured = capsys.readouterr()
        assert "Could not check advisories" in captured.out

    def test_fails_cleanly_on_advisory_read_timeout(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """A bare TimeoutError from the advisory fetch is reported, not raised.

        urllib only wraps request-phase errors in URLError; a timeout
        waiting for response headers escapes urlopen_with_retry() as a
        bare TimeoutError once retries are exhausted.
        """
        version_file = tmp_path / "VERSION"
        version_file.write_text("htmx 2.0.8\nhtmx-ext-sse 2.2.4\n")

        with (
            patch.object(
                check_vendor_security,
                "VERSION_FILE",
                version_file,
            ),
            patch(
                "airut.http.urllib.request.urlopen",
                side_effect=TimeoutError("The read operation timed out"),
            ),
            patch("airut.http.time.sleep"),
        ):
            result = check_vendor_security.main()

        assert result == 1
        captured = capsys.readouterr()
        assert "Could not check advisories for htmx" in captured.out
        assert "timed out" in captured.out

    def test_fails_cleanly_on_latest_version_read_timeout(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """A bare TimeoutError from the npm fetch is reported, not raised."""
        version_file = tmp_path / "VERSION"
        version_file.write_text("htmx 2.0.8\nhtmx-ext-sse 2.2.4\n")

        with (
            patch.object(
                check_vendor_security,
                "VERSION_FILE",
                version_file,
            ),
            patch(
                "scripts.check_vendor_security.check_advisories",
                return_value=[],
            ),
            patch(
                "airut.http.urllib.request.urlopen",
                side_effect=TimeoutError("The read operation timed out"),
            ),
            patch("airut.http.time.sleep"),
        ):
            result = check_vendor_security.main()

        assert result == 1
        captured = capsys.readouterr()
        assert "Could not check latest version for htmx" in captured.out
        assert "timed out" in captured.out

    def test_fails_cleanly_on_latest_version_truncated_response(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """An HTTPException from the npm fetch is reported, not raised."""
        version_file = tmp_path / "VERSION"
        version_file.write_text("htmx 2.0.8\nhtmx-ext-sse 2.2.4\n")

        with (
            patch.object(
                check_vendor_security,
                "VERSION_FILE",
                version_file,
            ),
            patch(
                "scripts.check_vendor_security.check_advisories",
                return_value=[],
            ),
            patch(
                "airut.http.urllib.request.urlopen",
                side_effect=http.client.BadStatusLine(""),
            ),
            patch("airut.http.time.sleep"),
        ):
            result = check_vendor_security.main()

        assert result == 1
        captured = capsys.readouterr()
        assert "Could not check latest version for htmx" in captured.out
        assert "BadStatusLine" in captured.out

    def test_fails_on_advisory_check_invalid_response(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """Returns 1 when advisory API returns unexpected response format."""
        version_file = tmp_path / "VERSION"
        version_file.write_text("htmx 2.0.8\nhtmx-ext-sse 2.2.4\n")

        with (
            patch.object(
                check_vendor_security,
                "VERSION_FILE",
                version_file,
            ),
            patch(
                "scripts.check_vendor_security.check_advisories",
                side_effect=ValueError("Unexpected OSV API response"),
            ),
        ):
            result = check_vendor_security.main()

        assert result == 1
        captured = capsys.readouterr()
        assert "Could not check advisories" in captured.out
