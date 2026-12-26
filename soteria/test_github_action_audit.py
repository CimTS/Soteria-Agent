"""
Pytest tests for GitHub Action audit script components.
"""

from soteria.findings_filter import HardExclusionRules


class TestHardExclusionRules:
    """Test the HardExclusionRules patterns."""

    def test_dos_patterns(self):
        """Test DOS pattern exclusions."""

        dos_findings = [
            {"description": "Potential denial of service vulnerability"},
            {"description": "DOS attack through resource exhaustion"},
            {"description": "Infinite loop causing resource exhaustion"},
        ]

        for finding in dos_findings:
            reason = HardExclusionRules.get_exclusion_reason(finding)
            assert reason is not None
            assert "dos" in reason.lower()

    def test_rate_limiting_patterns(self):
        """Test rate limiting pattern exclusions."""

        rate_limit_findings = [
            {"description": "Missing rate limiting on endpoint"},
            {"description": "No rate limit implemented for API"},
            {"description": "Implement rate limiting for this route"},
        ]

        for finding in rate_limit_findings:
            reason = HardExclusionRules.get_exclusion_reason(finding)
            assert reason is not None
            assert "rate limit" in reason.lower()

    def test_open_redirect_patterns(self):
        """Test open redirect pattern exclusions."""

        redirect_findings = [
            {"description": "Open redirect vulnerability found"},
            {"description": "Unvalidated redirect in URL parameter"},
            {"description": "Redirect attack possible through user input"},
        ]

        for finding in redirect_findings:
            reason = HardExclusionRules.get_exclusion_reason(finding)
            assert reason is not None
            assert "open redirect" in reason.lower()

    def test_markdown_file_exclusion(self):
        """Test that findings in .md files are excluded."""

        md_findings = [
            {"file": "README.md", "description": "SQL injection vulnerability"},
            {"file": "docs/security.md", "description": "Command injection found"},
            {"file": "CHANGELOG.MD", "description": "XSS vulnerability"},  # Test case insensitive
            {"file": "path/to/file.Md", "description": "Path traversal"},  # Mixed case
        ]

        for finding in md_findings:
            reason = HardExclusionRules.get_exclusion_reason(finding)
            assert reason is not None
            assert "markdown" in reason.lower()

    def test_non_markdown_files_not_excluded(self):
        """Test that findings in non-.md files are not excluded due to file extension."""

        non_md_findings = [
            {"file": "main.py", "description": "SQL injection vulnerability"},
            {"file": "server.js", "description": "Command injection found"},
            {"file": "index.html", "description": "XSS vulnerability"},
            {"file": "config.yml", "description": "Hardcoded credentials"},
            {"file": "README.txt", "description": "Path traversal"},
            {"file": "file.mdx", "description": "Security issue"},  # Not .md
        ]

        for finding in non_md_findings:
            reason = HardExclusionRules.get_exclusion_reason(finding)
            # Should not be excluded for being a markdown file
            # (might be excluded for other reasons like DOS patterns)
            if reason:
                assert "markdown" not in reason.lower()

    def test_keeps_real_vulnerabilities(self):
        """Test that real vulnerabilities are not excluded."""

        real_vulns = [
            {"file": "auth.py", "description": "SQL injection in user authentication"},
            {"file": "exec.js", "description": "Command injection through user input"},
            {"file": "comments.php", "description": "Cross-site scripting in comment field"},
            {"file": "upload.go", "description": "Path traversal in file upload"},
        ]

        for finding in real_vulns:
            reason = HardExclusionRules.get_exclusion_reason(finding)
            assert reason is None
