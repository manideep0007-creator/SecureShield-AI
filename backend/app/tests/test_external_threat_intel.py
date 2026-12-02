import asyncio
from datetime import datetime, timedelta, timezone
import time
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

import httpx

from app.config.config import settings
from app.engines.url_engine import URLEngine
from app.fusion.risk_fusion import fuse_engine_results
from app.intelligence import external_providers as ep
from app.models.risk_assessment import RiskClassification
from app.models.scan_input import ScanInput


def _mock_response(status_code: int, json_body=None, headers=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    if isinstance(json_body, Exception):
        resp.json.side_effect = json_body
    else:
        resp.json.return_value = json_body
    return resp


class TestExternalThreatIntelligence(unittest.TestCase):
    def setUp(self):
        ep.abuseipdb_resilience.reset()
        ep.otx_resilience.reset()
        self.key_patch = patch.multiple(
            settings,
            ABUSEIPDB_API_KEY="test-abuse-key-123",
            ALIENVAULT_OTX_API_KEY="test-otx-key-123",
            EXTERNAL_INTEL_TIMEOUT_SECONDS=2.0,
        )
        self.key_patch.start()

    def tearDown(self):
        self.key_patch.stop()
        ep.abuseipdb_resilience.reset()
        ep.otx_resilience.reset()

    def test_private_loopback_reserved_ips_and_internal_domains_are_never_queried(self):
        async def _run():
            for bad_ip in ("127.0.0.1", "10.0.0.1", "192.168.1.10", "169.254.169.254", "::1", "not-an-ip"):
                res_abuse = await ep.check_abuseipdb(bad_ip)
                self.assertTrue(res_abuse.get("skipped"))
                self.assertEqual(res_abuse["verdict"], "unknown")

                res_otx = await ep.check_alienvault_otx(bad_ip, indicator_type="ip")
                self.assertTrue(res_otx.get("skipped"))
                self.assertEqual(res_otx["verdict"], "unknown")

            for internal_host in ("hr.corp", "nas.home", "pc.localdomain", "ptr.in-addr.arpa", "intranet.local"):
                res_otx = await ep.check_alienvault_otx(internal_host, indicator_type="domain")
                self.assertTrue(res_otx.get("skipped"))
                self.assertEqual(res_otx["verdict"], "unknown")

        asyncio.run(_run())

    def test_confirmed_malicious_ip_and_suspicious_ip_only_guard(self):
        async def _run():
            with patch("app.intelligence.external_providers.httpx.AsyncClient") as mock_client_cls:
                client = AsyncMock()
                mock_client_cls.return_value.__aenter__.return_value = client
                client.get.return_value = _mock_response(
                    200,
                    {"data": {"abuseConfidenceScore": 92, "totalReports": 15, "isWhitelisted": False, "countryCode": "RU"}},
                )
                res_abuse = await ep.check_abuseipdb("45.33.32.156")
                self.assertEqual(res_abuse["verdict"], "malicious")

            # AbuseIPDB alone (without OTX, GSB, or lexical evidence) -> never Phishing/Malware
            engine = URLEngine()
            with (
                patch("app.engines.url_engine.check_google_safe_browsing", new=AsyncMock(return_value={"gsb_score": 0.0})),
                patch("app.intelligence.external_providers.check_abuseipdb", new=AsyncMock(return_value={"provider": "abuseipdb", "verdict": "malicious", "score": 0.75, "abuse_confidence_score": 92, "total_reports": 15})),
                patch("app.intelligence.external_providers.check_alienvault_otx", new=AsyncMock(return_value={"provider": "alienvault_otx", "verdict": "unknown", "score": 0.0})),
                patch("app.engines.url_engine.lexical_heuristics", return_value={"lexical_score": 0.0, "lexical_flags": [], "evidence": []}),
            ):
                res = await engine.analyze(ScanInput(url="https://45.33.32.156/"))
                assessment = fuse_engine_results([res])
                self.assertLess(assessment.risk_score, 45.0)
                self.assertEqual(assessment.classification, RiskClassification.SUSPICIOUS)

        asyncio.run(_run())

    def test_known_malicious_domain_via_otx(self):
        recent_iso = datetime.now(timezone.utc).isoformat()

        async def _run():
            with patch("app.intelligence.external_providers.httpx.AsyncClient") as mock_client_cls:
                client = AsyncMock()
                mock_client_cls.return_value.__aenter__.return_value = client
                client.get.return_value = _mock_response(
                    200,
                    {
                        "pulse_info": {
                            "count": 3,
                            "pulses": [
                                {"name": "Phishing Campaign", "tags": ["phishing"], "malware_families": [], "modified": recent_iso},
                                {"name": "C2 Tracker", "tags": ["c2", "malware"], "malware_families": ["RedLine"], "modified": recent_iso},
                            ],
                        }
                    },
                )
                otx_res = await ep.check_alienvault_otx("evil-login-portal.example", "domain")
                self.assertEqual(otx_res["verdict"], "malicious")

        asyncio.run(_run())

    def test_legitimate_url_and_no_threat_intel_match(self):
        async def _run():
            with patch("app.intelligence.external_providers.httpx.AsyncClient") as mock_client_cls:
                client = AsyncMock()
                mock_client_cls.return_value.__aenter__.return_value = client
                client.get.return_value = _mock_response(200, {"pulse_info": {"count": 0, "pulses": []}})
                otx_res = await ep.check_alienvault_otx("clean-unknown-site.example", "domain")
                self.assertEqual(otx_res["verdict"], "unknown")

            engine = URLEngine()
            with (
                patch("app.engines.url_engine.check_google_safe_browsing", new=AsyncMock(return_value={"gsb_score": 0.0})),
                patch("app.engines.url_engine._get_domain_age_days", new=AsyncMock(return_value=5000)),
                patch("app.intelligence.external_providers.check_abuseipdb", new=AsyncMock(return_value={"provider": "abuseipdb", "verdict": "unknown", "score": 0.0, "skipped": True})),
                patch("app.intelligence.external_providers.check_alienvault_otx", new=AsyncMock(return_value={"provider": "alienvault_otx", "verdict": "unknown", "score": 0.0})),
            ):
                res = await engine.analyze(ScanInput(url="https://github.com/torvalds/linux"))
                assessment = fuse_engine_results([res])
                self.assertEqual(assessment.classification, RiskClassification.SAFE)

        asyncio.run(_run())

    def test_error_handling_timeout_401_403_429_5xx_invalid_json(self):
        async def _run():
            for code in (401, 403, 429, 500, 503):
                ep.abuseipdb_resilience.reset()
                with patch("app.intelligence.external_providers.httpx.AsyncClient") as mock_client_cls:
                    client = AsyncMock()
                    mock_client_cls.return_value.__aenter__.return_value = client
                    client.get.return_value = _mock_response(code, {}, headers={"Retry-After": "1"})
                    res = await ep.check_abuseipdb("8.8.8.8")
                    self.assertEqual(res["verdict"], "unknown")
                    self.assertIn("error", res)

            ep.otx_resilience.reset()
            with patch("app.intelligence.external_providers.httpx.AsyncClient") as mock_client_cls:
                client = AsyncMock()
                mock_client_cls.return_value.__aenter__.return_value = client
                client.get.side_effect = httpx.TimeoutException("timed out")
                res = await ep.check_alienvault_otx("timeout.example", "domain")
                self.assertEqual(res["verdict"], "unknown")
                self.assertIn("error", res)

            ep.otx_resilience.reset()
            with patch("app.intelligence.external_providers.httpx.AsyncClient") as mock_client_cls:
                client = AsyncMock()
                mock_client_cls.return_value.__aenter__.return_value = client
                client.get.return_value = _mock_response(200, ValueError("bad json"))
                res = await ep.check_alienvault_otx("badjson.example", "domain")
                self.assertEqual(res["verdict"], "unknown")
                self.assertIn("error", res)

        asyncio.run(_run())

    def test_cache_hit_expiry_dedup_and_circuit_breaker(self):
        async def _run():
            with patch("app.intelligence.external_providers.httpx.AsyncClient") as mock_client_cls:
                client = AsyncMock()
                mock_client_cls.return_value.__aenter__.return_value = client
                client.get.return_value = _mock_response(200, {"data": {"abuseConfidenceScore": 80, "totalReports": 5}})
                r1, r2 = await asyncio.gather(
                    ep.check_abuseipdb("1.2.3.4"),
                    ep.check_abuseipdb("1.2.3.4"),
                )
                r3 = await ep.check_abuseipdb("1.2.3.4")
                self.assertEqual(r1["verdict"], "malicious")
                self.assertEqual(r2["verdict"], "malicious")
                self.assertEqual(r3["verdict"], "malicious")
                self.assertEqual(client.get.await_count, 1)

            ep.abuseipdb_resilience._cache.clear()
            with patch("app.intelligence.external_providers.httpx.AsyncClient") as mock_client_cls:
                client = AsyncMock()
                mock_client_cls.return_value.__aenter__.return_value = client
                client.get.return_value = _mock_response(200, {"data": {"abuseConfidenceScore": 10, "totalReports": 1}})
                r4 = await ep.check_abuseipdb("1.2.3.4")
                self.assertEqual(r4["verdict"], "unknown")
                self.assertEqual(client.get.await_count, 1)

            ep.otx_resilience.reset()
            with patch("app.intelligence.external_providers.httpx.AsyncClient") as mock_client_cls:
                client = AsyncMock()
                mock_client_cls.return_value.__aenter__.return_value = client
                client.get.return_value = _mock_response(500, {})
                for idx in range(3):
                    await ep.check_alienvault_otx(f"fail{idx}.example", "domain")
                calls_before = client.get.await_count
                res_open = await ep.check_alienvault_otx("skipped-by-breaker.example", "domain")
                self.assertEqual(res_open["error"], "AlienVaultOTX_CIRCUIT_OPEN")
                self.assertEqual(client.get.await_count, calls_before)

        asyncio.run(_run())

    def test_overlapping_providers_and_independent_failure(self):
        async def _run():
            engine = URLEngine()
            # AbuseIPDB + OTX corroborated malicious IP -> high confidence Phishing without double-counting overflow
            with (
                patch("app.engines.url_engine.check_google_safe_browsing", new=AsyncMock(return_value={"gsb_score": 0.0})),
                patch("app.engines.url_engine._get_domain_age_days", new=AsyncMock(return_value=10)),
                patch("app.intelligence.external_providers.check_abuseipdb", new=AsyncMock(return_value={"provider": "abuseipdb", "verdict": "malicious", "score": 0.75, "abuse_confidence_score": 95, "total_reports": 25})),
                patch("app.intelligence.external_providers.check_alienvault_otx", new=AsyncMock(return_value={"provider": "alienvault_otx", "verdict": "malicious", "score": 0.75, "pulse_count": 4, "relevant_pulse_count": 3})),
            ):
                res = await engine.analyze(ScanInput(url="https://45.33.32.156/auth"))
                assessment = fuse_engine_results([res])
                self.assertIn("abuseipdb_malicious", res.flags)
                self.assertIn("otx_malicious", res.flags)
                self.assertLessEqual(assessment.risk_score, 100.0)
                self.assertGreaterEqual(assessment.risk_score, 85.0)
                self.assertEqual(assessment.classification, RiskClassification.PHISHING)

            # One provider failing while OTX + local lexical evidence succeed
            with (
                patch("app.engines.url_engine.check_google_safe_browsing", new=AsyncMock(return_value={"gsb_score": 0.0})),
                patch("app.engines.url_engine._get_domain_age_days", new=AsyncMock(return_value=10)),
                patch("app.intelligence.external_providers.check_abuseipdb", new=AsyncMock(return_value={"provider": "abuseipdb", "verdict": "unknown", "score": 0.0, "error": "ABUSEIPDB_UNAVAILABLE"})),
                patch("app.intelligence.external_providers.check_alienvault_otx", new=AsyncMock(return_value={"provider": "alienvault_otx", "verdict": "malicious", "score": 0.75, "pulse_count": 4, "relevant_pulse_count": 3})),
            ):
                res = await engine.analyze(ScanInput(url="http://login-verify.xyz/auth"))
                assessment = fuse_engine_results([res])
                self.assertIn("otx_malicious", res.flags)
                self.assertGreaterEqual(assessment.risk_score, 55.0)

        asyncio.run(_run())

    def test_isolated_secondary_provider_never_escalates_to_phishing_or_malware(self):
        async def _run():
            engine = URLEngine()
            isolated_cases = [
                (
                    {"provider": "abuseipdb", "verdict": "malicious", "score": 0.75, "abuse_confidence_score": 95, "total_reports": 20},
                    {"provider": "alienvault_otx", "verdict": "unknown", "score": 0.0},
                ),
                (
                    {"provider": "abuseipdb", "verdict": "unknown", "score": 0.0, "skipped": True},
                    {"provider": "alienvault_otx", "verdict": "malicious", "score": 0.75, "pulse_count": 3, "relevant_pulse_count": 2},
                ),
            ]
            for abuse_r, otx_r in isolated_cases:
                with (
                    patch("app.engines.url_engine.check_google_safe_browsing", new=AsyncMock(return_value={"gsb_score": 0.0})),
                    patch("app.engines.url_engine._get_domain_age_days", new=AsyncMock(return_value=365)),
                    patch("app.intelligence.external_providers.check_abuseipdb", new=AsyncMock(return_value=abuse_r)),
                    patch("app.intelligence.external_providers.check_alienvault_otx", new=AsyncMock(return_value=otx_r)),
                    patch("app.engines.url_engine.lexical_heuristics", return_value={"lexical_score": 0.0, "lexical_flags": [], "evidence": []}),
                ):
                    res = await engine.analyze(ScanInput(url="https://uncorroborated.example/page"))
                    assessment = fuse_engine_results([res])
                    self.assertLess(assessment.risk_score, 45.0)
                    self.assertEqual(assessment.classification, RiskClassification.SUSPICIOUS)

        asyncio.run(_run())

    def test_inflight_cancellation_propagates_to_deduplicated_waiters(self):
        async def _run():
            ep.otx_resilience.reset()
            started = asyncio.Event()
            gate = asyncio.Event()

            async def slow_fn():
                started.set()
                await gate.wait()
                return ep.ProviderCallResult(ok=True, status_code=200, data={"ok": True})

            primary = asyncio.create_task(ep.otx_resilience.execute("cancel-key", slow_fn))
            await started.wait()
            waiter = asyncio.create_task(ep.otx_resilience.execute("cancel-key", slow_fn))
            await asyncio.sleep(0)

            primary.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await primary
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(waiter, timeout=1.0)
            self.assertNotIn("cancel-key", ep.otx_resilience._inflight)

        asyncio.run(_run())

    def test_otx_url_normalization(self):
        self.assertEqual(
            ep._normalize_otx_url("  HTTPS://Example.COM:443/Path/Sub#frag "),
            "https://example.com/Path/Sub",
        )
        self.assertEqual(
            ep._normalize_otx_url("http://example.com:80"),
            "http://example.com/",
        )
        self.assertEqual(
            ep._normalize_otx_url("https://example.com/a%20b?x=1#top"),
            "https://example.com/a%20b?x=1",
        )
        self.assertIsNone(ep._normalize_otx_url("https://intranet.corp/secret"))
        self.assertIsNone(ep._normalize_otx_url("ftp://example.com/file"))

    def test_otx_pulse_evaluation_age_generic_and_incomplete(self):
        now = datetime.now(timezone.utc)
        recent = now.isoformat()
        stale = (now - timedelta(days=240)).isoformat()

        verdict, score, _, _ = ep._evaluate_otx_pulses({"pulse_info": {"count": 10, "pulses": []}}, now=now)
        self.assertEqual(verdict, "suspicious")
        self.assertLess(score, 0.5)

        verdict, _, _, rel = ep._evaluate_otx_pulses({
            "pulse_info": {
                "count": 2,
                "pulses": [
                    {"name": "Online Scam List", "tags": ["scam"], "modified": recent},
                    {"name": "Fraud Report", "tags": ["fraud"], "modified": recent},
                ],
            }
        }, now=now)
        self.assertEqual(verdict, "suspicious")
        self.assertEqual(rel, 0)

        verdict, _, _, rel = ep._evaluate_otx_pulses({
            "pulse_info": {
                "count": 2,
                "pulses": [
                    {"name": "Old Phishing", "tags": ["phishing"], "modified": stale},
                    {"name": "Old Malware", "tags": ["malware"], "modified": stale},
                ],
            }
        }, now=now)
        self.assertEqual(verdict, "suspicious")
        self.assertEqual(rel, 0)

        verdict, score, _, rel = ep._evaluate_otx_pulses({
            "pulse_info": {
                "count": 2,
                "pulses": [
                    {"name": "Active Phishing", "tags": ["phishing"], "modified": recent},
                    {"name": "Active C2", "tags": ["c2"], "malware_families": ["AgentTesla"], "modified": recent},
                ],
            }
        }, now=now)
        self.assertEqual(verdict, "malicious")
        self.assertEqual(rel, 2)
        self.assertEqual(score, 0.75)

    def test_before_vs_after_two_provider_mocked_evaluation(self):
        labeled_dataset = [
            ("https://github.com/torvalds/linux", 0, {}),
            ("https://accounts.google.com/signin/v2/identifier", 0, {}),
            ("https://en.wikipedia.org/wiki/Security", 0, {}),
            ("https://münchen.de/rathaus", 0, {}),
            ("https://docs.python.org/3/library/", 0, {}),
            ("https://clean-startup.example/about", 0, {}),
            ("http://paypal.com.account-update.xyz/login", 1, {}),
            ("https://pаypal.com/signin", 1, {}),
            ("https://45.33.32.156/portal", 1, {"abuseipdb": ("malicious", 0.75), "otx": ("malicious", 0.75)}),
            ("http://198.51.100.42/verify", 1, {"abuseipdb": ("malicious", 0.75), "otx": ("malicious", 0.75)}),
        ]

        async def _eval(with_external: bool):
            engine = URLEngine()
            tp = fp = tn = fn = 0
            latencies_ms = []
            for url, label, intel_map in labeled_dataset:
                t0 = time.perf_counter()
                if with_external:
                    abuse_v, abuse_s = intel_map.get("abuseipdb", ("unknown", 0.0))
                    otx_v, otx_s = intel_map.get("otx", ("unknown", 0.0))
                else:
                    abuse_v, abuse_s = ("unknown", 0.0)
                    otx_v, otx_s = ("unknown", 0.0)

                with (
                    patch("app.engines.url_engine.check_google_safe_browsing", new=AsyncMock(return_value={"gsb_score": 0.0})),
                    patch("app.engines.url_engine._get_domain_age_days", new=AsyncMock(return_value=365)),
                    patch("app.intelligence.external_providers.check_abuseipdb", new=AsyncMock(return_value={"provider": "abuseipdb", "verdict": abuse_v, "score": abuse_s, "abuse_confidence_score": 90 if abuse_s else 0, "total_reports": 10 if abuse_s else 0})),
                    patch("app.intelligence.external_providers.check_alienvault_otx", new=AsyncMock(return_value={"provider": "alienvault_otx", "verdict": otx_v, "score": otx_s, "pulse_count": 3 if otx_s else 0, "relevant_pulse_count": 2 if otx_s else 0})),
                ):
                    res = await engine.analyze(ScanInput(url=url))
                latencies_ms.append((time.perf_counter() - t0) * 1000.0)
                pred = 1 if res.risk_score >= 45.0 else 0
                if pred == 1 and label == 1:
                    tp += 1
                elif pred == 1 and label == 0:
                    fp += 1
                elif pred == 0 and label == 0:
                    tn += 1
                else:
                    fn += 1
            precision = tp / (tp + fp) if (tp + fp) else 0.0
            recall = tp / (tp + fn) if (tp + fn) else 0.0
            f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
            return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4)}

        async def _run():
            before = await _eval(with_external=False)
            after = await _eval(with_external=True)
            self.assertEqual(after["fp"], 0)
            self.assertGreater(after["recall"], before["recall"])
            self.assertGreater(after["f1"], before["f1"])

        asyncio.run(_run())
