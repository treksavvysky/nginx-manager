"""
Unit tests for certificate manager.

Tests the CertManager class with mocked ACME service.
"""

import json
import stat
from datetime import datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from core.cert_manager import (
    CertificateError,
    CertificateNotFoundError,
    CertManager,
)
from models.certificate import (
    Certificate,
    CertificateDryRunResult,
    CertificateStatus,
    CertificateType,
)


class TestCertManagerInit:
    """Test CertManager initialization."""

    def test_cert_manager_creation(self):
        """Test CertManager can be created."""
        with patch("core.cert_manager.get_acme_service"), patch("core.cert_manager.get_database"):
            manager = CertManager()
            assert manager is not None


class TestCertManagerDNSCheck:
    """Test DNS checking functionality."""

    @pytest.mark.asyncio
    async def test_check_domain_dns_resolves(self):
        """Test DNS check for domain that resolves."""
        with patch("core.cert_manager.get_acme_service"), patch("core.cert_manager.get_database"):
            manager = CertManager()

        with patch("asyncio.to_thread") as mock_thread:
            mock_thread.return_value = [(2, 1, 6, "", ("93.184.216.34", 0))]
            resolves, ips = await manager.check_domain_dns("example.com")
            assert resolves is True
            assert len(ips) > 0

    @pytest.mark.asyncio
    async def test_check_domain_dns_not_resolves(self):
        """Test DNS check for domain that doesn't resolve."""
        import socket

        with patch("core.cert_manager.get_acme_service"), patch("core.cert_manager.get_database"):
            manager = CertManager()

        with patch("asyncio.to_thread") as mock_thread:
            mock_thread.side_effect = socket.gaierror("Name not resolved")
            resolves, ips = await manager.check_domain_dns("nonexistent.invalid")
            assert resolves is False
            assert len(ips) == 0


class TestCertManagerDryRun:
    """Test dry-run functionality."""

    @pytest.mark.asyncio
    async def test_request_certificate_dry_run_success(self):
        """Test dry-run certificate request with valid domain."""
        with patch("core.cert_manager.get_acme_service"), patch("core.cert_manager.get_database"):
            manager = CertManager()

        with patch.object(manager, "check_domain_dns", return_value=(True, ["1.2.3.4"])):
            with patch.object(manager, "check_port_accessible", return_value=True):
                result = await manager.request_certificate(domain="example.com", dry_run=True)

                assert isinstance(result, CertificateDryRunResult)
                assert result.would_succeed is True
                assert result.domain_resolves is True
                assert result.port_80_accessible is True

    @pytest.mark.asyncio
    async def test_request_certificate_dry_run_dns_failure(self):
        """Test dry-run certificate request with DNS failure."""
        with patch("core.cert_manager.get_acme_service"), patch("core.cert_manager.get_database"):
            manager = CertManager()

        with patch.object(manager, "check_domain_dns", return_value=(False, [])):
            with patch.object(manager, "check_port_accessible", return_value=False):
                result = await manager.request_certificate(domain="example.com", dry_run=True)

                assert isinstance(result, CertificateDryRunResult)
                assert result.would_succeed is False
                assert result.domain_resolves is False
                assert len(result.warnings) > 0


class TestCertManagerDatabase:
    """Test database operations."""

    @pytest.mark.asyncio
    async def test_certificate_to_db_conversion(self):
        """Test converting certificate to database format."""
        with patch("core.cert_manager.get_acme_service"), patch("core.cert_manager.get_database"):
            manager = CertManager()

        cert = Certificate(
            domain="example.com",
            alt_names=["www.example.com"],
            certificate_type=CertificateType.LETSENCRYPT,
            status=CertificateStatus.VALID,
            issuer="Let's Encrypt",
            not_after=datetime.utcnow() + timedelta(days=90),
        )

        db_row = await manager._certificate_to_db(cert)

        assert db_row["domain"] == "example.com"
        assert json.loads(db_row["alt_names_json"]) == ["www.example.com"]
        assert db_row["certificate_type"] == "letsencrypt"
        assert db_row["status"] == "valid"

    @pytest.mark.asyncio
    async def test_db_to_certificate_conversion(self):
        """Test converting database row to certificate."""
        with patch("core.cert_manager.get_acme_service"), patch("core.cert_manager.get_database"):
            manager = CertManager()

        db_row = {
            "id": "cert-123",
            "domain": "example.com",
            "alt_names_json": '["www.example.com"]',
            "certificate_type": "letsencrypt",
            "status": "valid",
            "cert_path": "/etc/ssl/certs/example.com/fullchain.pem",
            "key_path": "/etc/ssl/certs/example.com/privkey.pem",
            "chain_path": None,
            "issuer": "Let's Encrypt",
            "serial_number": "abc123",
            "not_before": "2024-01-01T00:00:00",
            "not_after": "2024-04-01T00:00:00",
            "fingerprint_sha256": "abc",
            "created_at": "2024-01-01T00:00:00",
            "last_renewed": None,
            "renewal_attempts": 0,
            "last_renewal_error": None,
            "auto_renew": True,
            "acme_account_id": None,
            "acme_order_url": None,
        }

        cert = await manager._db_to_certificate(db_row)

        assert cert.id == "cert-123"
        assert cert.domain == "example.com"
        assert cert.alt_names == ["www.example.com"]
        assert cert.certificate_type == CertificateType.LETSENCRYPT
        assert cert.status == CertificateStatus.VALID


class TestCertManagerRenewal:
    """Test certificate renewal functionality."""

    @pytest.mark.asyncio
    async def test_renew_certificate_not_found(self):
        """Test renewal fails when certificate not found."""
        with patch("core.cert_manager.get_acme_service"), patch("core.cert_manager.get_database"):
            manager = CertManager()

        with patch.object(manager, "get_certificate", return_value=None):
            with pytest.raises(CertificateNotFoundError):
                await manager.renew_certificate(domain="nonexistent.com")

    @pytest.mark.asyncio
    async def test_renew_certificate_custom_rejected(self):
        """Test renewal fails for custom certificates."""
        with patch("core.cert_manager.get_acme_service"), patch("core.cert_manager.get_database"):
            manager = CertManager()

        custom_cert = Certificate(
            domain="example.com", certificate_type=CertificateType.CUSTOM, status=CertificateStatus.VALID
        )

        with patch.object(manager, "get_certificate", return_value=custom_cert):
            with pytest.raises(CertificateError) as exc_info:
                await manager.renew_certificate(domain="example.com")
            assert "custom" in str(exc_info.value.message).lower()

    @pytest.mark.asyncio
    async def test_renew_certificate_dry_run_not_needed(self):
        """Test dry-run renewal when not needed."""
        with patch("core.cert_manager.get_acme_service"), patch("core.cert_manager.get_database"):
            manager = CertManager()

        cert = Certificate(
            domain="example.com",
            certificate_type=CertificateType.LETSENCRYPT,
            status=CertificateStatus.VALID,
            not_after=datetime.utcnow() + timedelta(days=60),  # Not expiring soon
        )

        with patch.object(manager, "get_certificate", return_value=cert):
            result = await manager.renew_certificate(domain="example.com", dry_run=True)

            assert isinstance(result, CertificateDryRunResult)
            # Should indicate renewal not needed
            assert any(
                "not needed" in w.get("code", "").lower() or "remaining" in w.get("message", "").lower()
                for w in result.warnings
            )


class TestCertManagerRevocation:
    """Test certificate revocation functionality."""

    @pytest.mark.asyncio
    async def test_revoke_certificate_not_found(self):
        """Test revocation fails when certificate not found."""
        with patch("core.cert_manager.get_acme_service"), patch("core.cert_manager.get_database"):
            manager = CertManager()

        with patch.object(manager, "get_certificate", return_value=None):
            with pytest.raises(CertificateNotFoundError):
                await manager.revoke_certificate(domain="nonexistent.com")

    @pytest.mark.asyncio
    async def test_revoke_certificate_dry_run(self):
        """Test dry-run revocation."""
        with patch("core.cert_manager.get_acme_service"), patch("core.cert_manager.get_database"):
            manager = CertManager()

        cert = Certificate(
            domain="example.com", certificate_type=CertificateType.LETSENCRYPT, status=CertificateStatus.VALID
        )

        with patch.object(manager, "get_certificate", return_value=cert):
            result = await manager.revoke_certificate(domain="example.com", dry_run=True)

            assert isinstance(result, CertificateDryRunResult)
            assert result.would_succeed is True


class TestCertManagerDiagnostic:
    """Test SSL diagnostic functionality."""

    @pytest.mark.asyncio
    async def test_diagnose_ssl_ready(self):
        """Test diagnostic when domain is ready for SSL."""
        with patch("core.cert_manager.get_acme_service"), patch("core.cert_manager.get_database"):
            manager = CertManager()

        with patch.object(manager, "check_domain_dns", return_value=(True, ["1.2.3.4"])):
            with patch.object(manager, "check_port_accessible", side_effect=[True, True]):
                with patch.object(manager, "get_certificate", return_value=None):
                    result = await manager.diagnose_ssl("example.com")

                    assert result.domain == "example.com"
                    assert result.dns_resolves is True
                    assert result.port_80_open is True
                    assert result.ready_for_ssl is True

    @pytest.mark.asyncio
    async def test_diagnose_ssl_dns_failure(self):
        """Test diagnostic when DNS fails."""
        with patch("core.cert_manager.get_acme_service"), patch("core.cert_manager.get_database"):
            manager = CertManager()

        with patch.object(manager, "check_domain_dns", return_value=(False, [])):
            with patch.object(manager, "check_port_accessible", return_value=False):
                with patch.object(manager, "get_certificate", return_value=None):
                    result = await manager.diagnose_ssl("example.com")

                    assert result.dns_resolves is False
                    assert result.ready_for_ssl is False
                    assert len(result.issues) > 0

    @pytest.mark.asyncio
    async def test_diagnose_ssl_with_existing_cert(self):
        """Test diagnostic when certificate exists."""
        with patch("core.cert_manager.get_acme_service"), patch("core.cert_manager.get_database"):
            manager = CertManager()

        cert = Certificate(
            domain="example.com",
            certificate_type=CertificateType.LETSENCRYPT,
            status=CertificateStatus.VALID,
            issuer="Let's Encrypt",
            not_after=datetime.utcnow() + timedelta(days=90),
        )

        with patch.object(manager, "check_domain_dns", return_value=(True, ["1.2.3.4"])):
            with patch.object(manager, "check_port_accessible", side_effect=[True, True]):
                with patch.object(manager, "get_certificate", return_value=cert):
                    result = await manager.diagnose_ssl("example.com")

                    assert result.has_certificate is True
                    assert result.certificate_valid is True
                    assert result.certificate_issuer == "Let's Encrypt"


class TestCertManagerRenewalAndKeyFixes:
    """Regression tests for renewal, expiry scheduling, SAN deduplication, and PEM key saving."""

    @pytest.mark.asyncio
    async def test_get_expiring_soon_includes_expired_certs(self):
        """Expired certificates (days_left <= 0) must still be picked up for renewal."""
        with patch("core.cert_manager.get_acme_service"), patch("core.cert_manager.get_database"):
            manager = CertManager()

        expiring_soon = Certificate(
            domain="soon.example.com",
            certificate_type=CertificateType.LETSENCRYPT,
            status=CertificateStatus.VALID,
            not_after=datetime.utcnow() + timedelta(days=10),
        )
        already_expired = Certificate(
            domain="expired.example.com",
            certificate_type=CertificateType.LETSENCRYPT,
            status=CertificateStatus.EXPIRED,
            not_after=datetime.utcnow() - timedelta(days=5),
        )
        far_future = Certificate(
            domain="fresh.example.com",
            certificate_type=CertificateType.LETSENCRYPT,
            status=CertificateStatus.VALID,
            not_after=datetime.utcnow() + timedelta(days=60),
        )

        with patch.object(manager, "list_certificates", return_value=[expiring_soon, already_expired, far_future]):
            result = await manager.get_expiring_soon(days=30)

        domains = [c.domain for c in result]
        assert "soon.example.com" in domains
        assert "expired.example.com" in domains
        assert "fresh.example.com" not in domains

    @pytest.mark.asyncio
    async def test_renew_certificate_replaces_existing_valid_cert_and_deduplicates_sans(self):
        """renew_certificate passes replace_existing=True and filters duplicate apex domain from alt_names."""
        mock_acme = MagicMock()
        mock_acme.register_account = AsyncMock(return_value=MagicMock(id="acme-1"))
        mock_order = MagicMock(uri="https://acme.example/order/1", authorizations=[])
        mock_acme.create_order = AsyncMock(return_value=mock_order)
        mock_acme.poll_authorization = AsyncMock(return_value=mock_order)
        mock_acme.finalize_order = AsyncMock(return_value=(b"CERT", b"KEY", b"CHAIN"))

        mock_db = MagicMock()
        mock_db.delete = AsyncMock()
        mock_db.insert = AsyncMock()
        mock_db.update = AsyncMock()

        with (
            patch("core.cert_manager.get_acme_service", return_value=mock_acme),
            patch("core.cert_manager.get_database", return_value=mock_db),
        ):
            manager = CertManager()

        existing_valid = Certificate(
            domain="example.com",
            alt_names=["example.com", "www.example.com"],
            certificate_type=CertificateType.LETSENCRYPT,
            status=CertificateStatus.VALID,
            not_after=datetime.utcnow() + timedelta(days=15),
        )

        parsed_info = {
            "issuer": "Let's Encrypt",
            "serial_number": "1234",
            "not_before": datetime.utcnow(),
            "not_after": datetime.utcnow() + timedelta(days=90),
            "fingerprint_sha256": "deadbeef",
            "alt_names": ["example.com", "www.example.com"],
        }

        with (
            patch.object(manager, "get_certificate", return_value=existing_valid),
            patch.object(manager, "check_domain_dns", return_value=(True, ["1.2.3.4"])),
            patch.object(manager, "check_port_accessible", return_value=True),
            patch.object(manager, "_ensure_acme_challenge_routing", return_value=False),
            patch.object(manager, "_save_acme_account", new=AsyncMock()),
            patch.object(
                manager,
                "_save_certificate_files",
                new=AsyncMock(
                    return_value={
                        "fullchain_path": "/etc/ssl/certs/example.com/fullchain.pem",
                        "privkey_path": "/etc/ssl/certs/example.com/privkey.pem",
                        "chain_path": "/etc/ssl/certs/example.com/chain.pem",
                    }
                ),
            ),
            patch.object(manager, "_upgrade_site_to_ssl", new=AsyncMock(return_value=False)),
            patch("core.cert_manager.parse_certificate", return_value=parsed_info),
        ):
            # Direct request_certificate without replace_existing still rejects VALID cert
            with pytest.raises(CertificateError, match="already exists"):
                await manager.request_certificate(domain="example.com", alt_names=["example.com", "www.example.com"])

            # renew_certificate replaces the existing VALID cert and deduplicates domains
            renewed = await manager.renew_certificate(domain="example.com", force=False)

        assert renewed.status == CertificateStatus.VALID
        mock_db.delete.assert_awaited_once_with("certificates", "example.com", "domain")
        mock_acme.create_order.assert_awaited_once_with(["example.com", "www.example.com"])
        mock_acme.finalize_order.assert_awaited_once_with(mock_order, ["example.com", "www.example.com"])

    @pytest.mark.asyncio
    async def test_save_certificate_files_writes_plaintext_privkey_mode_600(self, tmp_path):
        """_save_certificate_files must write plaintext PEM privkey.pem (mode 600) for NGINX even when ENCRYPT_PRIVATE_KEYS=true."""
        with patch("core.cert_manager.get_acme_service"), patch("core.cert_manager.get_database"):
            manager = CertManager()

        cert_pem = b"-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----\n"
        key_pem = b"-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----\n"
        chain_pem = b"-----BEGIN CERTIFICATE-----\nCHAIN\n-----END CERTIFICATE-----\n"

        with (
            patch.object(manager, "_get_cert_dir", return_value=tmp_path / "example.com"),
            patch("core.cert_manager.get_encryption_service") as mock_enc,
        ):
            paths = await manager._save_certificate_files("example.com", cert_pem, key_pem, chain_pem)

        mock_enc.assert_not_called()
        privkey_path = tmp_path / "example.com" / "privkey.pem"
        assert paths["privkey_path"] == str(privkey_path)
        assert privkey_path.read_bytes() == key_pem
        assert stat.S_IMODE(privkey_path.stat().st_mode) == 0o600
        assert (tmp_path / "example.com" / "fullchain.pem").read_bytes() == cert_pem + chain_pem
