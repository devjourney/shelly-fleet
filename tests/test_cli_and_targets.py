import csv
import importlib.util
import io
from pathlib import Path
import socket
import tempfile
from typing import Any
import unittest
from unittest import mock

import httpx

from common.targets import (
    TargetResolutionError,
    build_hostname_candidates,
    classify_target,
    load_target_devices,
    parse_shelly_discovery_payload,
    resolve_single_device_host,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def load_script_module(script_name: str) -> Any:
    module_name = script_name.replace("-", "_").removesuffix(".py")
    spec = importlib.util.spec_from_file_location(module_name, REPO_ROOT / script_name)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TargetResolutionTests(unittest.IsolatedAsyncioTestCase):
    def test_classify_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = Path(tmpdir) / "devices.csv"
            csv_path.write_text("ip,name\n192.168.1.10,Plug\n", encoding="utf-8")

            no_ext_path = Path(tmpdir) / "device_list"
            no_ext_path.write_text("ip,name\n", encoding="utf-8")

            self.assertEqual(classify_target(str(csv_path)), "csv")
            self.assertEqual(classify_target(str(no_ext_path)), "csv")
            self.assertEqual(classify_target("192.168.1.50"), "device")
            self.assertEqual(classify_target("http://192.168.1.50/"), "device")
            self.assertEqual(classify_target("Kettle"), "device")
            self.assertEqual(classify_target("Donna's Bedside Lamp"), "device")
            self.assertEqual(classify_target("Washer/Dryer"), "device")

            # Missing .csv path must error immediately rather than falling back to DNS
            with self.assertRaisesRegex(TargetResolutionError, "CSV file not found"):
                classify_target(str(Path(tmpdir) / "missing.csv"))
            with self.assertRaisesRegex(TargetResolutionError, "CSV file not found"):
                classify_target("nonexistent.csv")
            with self.assertRaisesRegex(TargetResolutionError, "CSV file not found"):
                classify_target("./missing_list")
            with self.assertRaisesRegex(TargetResolutionError, "CSV file not found"):
                classify_target(str(Path(tmpdir) / "missing_no_ext"))
            with self.assertRaisesRegex(TargetResolutionError, "is a directory"):
                classify_target(tmpdir)

    def test_build_hostname_candidates(self) -> None:
        cands = build_hostname_candidates("Donna's Bedside Lamp")
        self.assertIn("Donna-s-Bedside-Lamp", cands)
        self.assertIn("Donna-s-Bedside-Lamp.local", cands)

        amp_cands = build_hostname_candidates("Shed Radio & Vacuum")
        self.assertEqual(amp_cands[0], "Shed-Radio---Vacuum")
        self.assertIn("Shed-Radio-Vacuum", amp_cands)
        self.assertIn("Shed-Radio---Vacuum.local", amp_cands)

        mdns_cands = build_hostname_candidates("shellyplug.local")
        self.assertEqual(mdns_cands[0], "shellyplug.local")
        self.assertNotIn("shellyplug.local.local", mdns_cands)

    async def test_resolve_single_device_host_ip_and_friendly_name(self) -> None:
        ip_res = await resolve_single_device_host("192.168.50.34")
        self.assertEqual(ip_res.ip, "192.168.50.34")
        self.assertEqual(ip_res.connect_host, "192.168.50.34")

        url_res = await resolve_single_device_host("http://192.168.50.34:8080/")
        self.assertEqual(url_res.ip, "192.168.50.34")
        self.assertEqual(url_res.connect_host, "192.168.50.34:8080")

        async def fake_getaddrinfo(host: str, port: Any, family: int = 0, type: int = 0, *args: Any, **kwargs: Any) -> Any:
            if host == "Donna-s-Bedside-Lamp" and family == socket.AF_INET:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.50.163", port))]
            if host == "shellyplug.local" and family == socket.AF_INET:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.50.94", port))]
            raise socket.gaierror(-2, "Name or service not known")

        loop = mock.MagicMock()
        loop.getaddrinfo = mock.AsyncMock(side_effect=fake_getaddrinfo)
        with mock.patch("asyncio.get_running_loop", return_value=loop):
            friendly_res = await resolve_single_device_host("Donna's Bedside Lamp")
            self.assertEqual(friendly_res.ip, "192.168.50.163")
            self.assertEqual(friendly_res.connect_host, "192.168.50.163")
            self.assertEqual(friendly_res.hostname, "Donna-s-Bedside-Lamp")

            mdns_fallback_res = await resolve_single_device_host("shellyplug")
            self.assertEqual(mdns_fallback_res.ip, "192.168.50.94")
            self.assertEqual(mdns_fallback_res.hostname, "shellyplug.local")

            with self.assertRaisesRegex(TargetResolutionError, "Could not resolve device"):
                await resolve_single_device_host("Unknown Lamp")

        # Single-device resolver rejects CSV files
        with self.assertRaisesRegex(TargetResolutionError, "Expected a single device"):
            await resolve_single_device_host("devices.csv")

    async def test_load_target_devices_single_device_probes_shelly(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/shelly":
                return httpx.Response(
                    200,
                    json={
                        "name": "Kettle",
                        "id": "shelly1pmg4-7c2c6778b920",
                        "model": "S4SW-001P16EU",
                        "gen": 4,
                        "ver": "2.0.1",
                        "app": "S1PMG4",
                        "auth_en": True,
                    },
                )
            return httpx.Response(404)

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            headers, rows, is_csv = await load_target_devices("192.168.50.63", client)

        self.assertFalse(is_csv)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ip"], "192.168.50.63")
        self.assertEqual(rows[0]["name"], "Kettle")
        self.assertEqual(rows[0]["generation"], "Gen4")
        self.assertEqual(rows[0]["version"], "2.0.1")
        self.assertEqual(rows[0]["auth_enabled"], "True")
        self.assertIn("name", headers)

    def test_parse_shelly_discovery_gen1(self) -> None:
        row = parse_shelly_discovery_payload(
            "192.168.50.10",
            {"type": "SHSW-1", "mac": "AABBCCDDEEFF", "auth": False, "fw": "20230913-112003/v1.14.0"},
        )
        assert row is not None
        self.assertEqual(row["generation"], "Gen1")
        self.assertEqual(row["model_or_type"], "SHSW-1")
        self.assertEqual(row["auth_enabled"], False)


class ScriptIntegrationTests(unittest.IsolatedAsyncioTestCase):
    def _mock_transport(self) -> httpx.MockTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            host = request.url.host
            path = request.url.path

            if host == "192.168.50.63":
                if path == "/shelly":
                    return httpx.Response(
                        200,
                        json={
                            "name": "Kettle",
                            "id": "shelly1pmg4-7c2c6778b920",
                            "model": "S4SW-001P16EU",
                            "gen": 4,
                            "ver": "2.0.0",
                            "app": "S1PMG4",
                            "auth_en": False,
                        },
                    )
                if path == "/rpc/Shelly.ListMethods":
                    return httpx.Response(
                        200,
                        json={
                            "methods": [
                                "Shelly.ListMethods",
                                "Shelly.GetStatus",
                                "Shelly.CheckForUpdate",
                                "Wifi.GetConfig",
                                "Cloud.GetConfig",
                                "Cloud.GetStatus",
                                "Sys.GetConfig",
                            ]
                        },
                    )
                if path == "/rpc/Shelly.GetStatus":
                    return httpx.Response(200, json={"sys": {"uptime": 123}, "wifi": {"sta_ip": "192.168.50.63"}})
                if path == "/rpc/Shelly.CheckForUpdate":
                    return httpx.Response(200, json={"stable": {"version": "2.0.1"}})
                if path == "/rpc/WiFi.GetConfig":
                    return httpx.Response(
                        200,
                        json={
                            "ap": {"enable": False},
                            "sta": {"enable": True, "ssid": "MainNet"},
                            "sta1": {"enable": False, "ssid": ""},
                        },
                    )
                if path == "/rpc/Cloud.GetConfig":
                    return httpx.Response(200, json={"enable": True, "server": "shelly-api-eu.shelly.cloud:6022/jrpc"})
                if path == "/rpc/Cloud.GetStatus":
                    return httpx.Response(200, json={"connected": True})
                if path == "/rpc/Sys.GetConfig":
                    return httpx.Response(
                        200,
                        json={
                            "location": {"tz": "America/New_York", "lat": 40.7128, "lon": -74.006},
                            "sntp": {"server": "time.cloudflare.com"},
                        },
                    )

            if host == "192.168.50.34":
                if path == "/shelly":
                    return httpx.Response(
                        200,
                        json={
                            "name": "Desk Accessories",
                            "id": "shelly2pmg3-b08184f1f168",
                            "model": "S3SW-002P16EU",
                            "gen": 3,
                            "ver": "2.0.1",
                            "app": "S2PMG3",
                            "auth_en": False,
                        },
                    )
                if path == "/rpc/Shelly.ListMethods":
                    return httpx.Response(
                        200,
                        json={
                            "methods": [
                                "Shelly.ListMethods",
                                "Shelly.CheckForUpdate",
                                "Cloud.GetConfig",
                                "Cloud.GetStatus",
                                "Matter.GetConfig",
                                "Matter.SetConfig",
                                "Matter.GetStatus",
                            ]
                        },
                    )
                if path == "/rpc/Shelly.CheckForUpdate":
                    return httpx.Response(200, json={"stable": {"version": "2.0.1"}})
                if path == "/rpc/Cloud.GetConfig":
                    return httpx.Response(200, json={"enable": False, "server": ""})
                if path == "/rpc/Cloud.GetStatus":
                    return httpx.Response(200, json={"connected": False})
                if path == "/rpc/Matter.GetConfig":
                    return httpx.Response(200, json={"enable": False})

            return httpx.Response(500, text="unexpected mock request")

        return httpx.MockTransport(handler)

    async def _run_script_main(
        self,
        script_name: str,
        argv: list[str],
        transport: httpx.MockTransport,
    ) -> tuple[str, str]:
        mod = load_script_module(script_name)
        orig_async_client = httpx.AsyncClient

        def patched_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
            kwargs["transport"] = transport
            return orig_async_client(*args, **kwargs)

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with (
            mock.patch("sys.argv", [script_name, *argv]),
            mock.patch("httpx.AsyncClient", side_effect=patched_client),
            mock.patch("sys.stdout", stdout_buf),
            mock.patch("sys.stderr", stderr_buf),
        ):
            await mod.main()

        return stdout_buf.getvalue(), stderr_buf.getvalue()

    async def test_wifi_report_single_ip_and_verbose(self) -> None:
        transport = self._mock_transport()
        stdout, stderr = await self._run_script_main("wifi-report.py", ["192.168.50.63", "-v"], transport)

        rows = list(csv.DictReader(io.StringIO(stdout)))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ip"], "192.168.50.63")
        self.assertEqual(rows[0]["name"], "Kettle")
        self.assertEqual(rows[0]["sta.ssid"], "MainNet")

        self.assertIn("[verbose] Target '192.168.50.63' is IP literal 192.168.50.63", stderr)
        self.assertIn("[verbose] Identified 192.168.50.63 (Kettle): Gen4 S4SW-001P16EU", stderr)
        self.assertIn("[verbose] [1/1] 192.168.50.63 (Kettle): ap.enable=False", stderr)
        self.assertIn("Checked 1 device(s): 1 ok (0 AP enabled), 0 unsupported, 0 error(s)", stderr)

    async def test_check_for_update_single_name_and_up_to_date_header(self) -> None:
        transport = self._mock_transport()

        async def fake_getaddrinfo(host: str, port: Any, family: int = 0, type: int = 0, *args: Any, **kwargs: Any) -> Any:
            if host == "Desk-Accessories" and family == socket.AF_INET:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.50.34", port))]
            if host == "Kettle" and family == socket.AF_INET:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.50.63", port))]
            raise socket.gaierror(-2, "Name or service not known")

        loop = mock.MagicMock()
        loop.getaddrinfo = mock.AsyncMock(side_effect=fake_getaddrinfo)

        with mock.patch("asyncio.get_running_loop", return_value=loop):
            # Up-to-date device still writes valid CSV header row
            stdout_ok, stderr_ok = await self._run_script_main(
                "check-for-update.py",
                ["Desk Accessories"],
                transport,
            )
            self.assertEqual(
                stdout_ok.strip(),
                "ip,name,current_firmware_version,available_firmware_version,auth_required",
            )
            self.assertIn("[1/1] 192.168.50.34 (Desk Accessories): up-to-date (fw=2.0.1)", stderr_ok)
            self.assertIn("Checked 1 device(s): 1 up-to-date, 0 update(s) available, 0 error(s)", stderr_ok)

            # Device with update available outputs row with discovered name and current version
            stdout_upd, stderr_upd = await self._run_script_main(
                "check-for-update.py",
                ["Kettle"],
                transport,
            )
            upd_rows = list(csv.DictReader(io.StringIO(stdout_upd)))
            self.assertEqual(len(upd_rows), 1)
            self.assertEqual(upd_rows[0]["ip"], "192.168.50.63")
            self.assertEqual(upd_rows[0]["name"], "Kettle")
            self.assertEqual(upd_rows[0]["current_firmware_version"], "2.0.0")
            self.assertEqual(upd_rows[0]["available_firmware_version"], "2.0.1")
            self.assertIn("[1/1] 192.168.50.63 (Kettle): update-available (2.0.0 -> 2.0.1)", stderr_upd)

    async def test_get_status_stdout_and_file_modes(self) -> None:
        transport = self._mock_transport()

        # Single device to stdout (no output_csv required)
        stdout, stderr = await self._run_script_main("get-status.py", ["192.168.50.63"], transport)
        rows = list(csv.DictReader(io.StringIO(stdout)))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "Kettle")
        self.assertEqual(rows[0]["status.sys.uptime"], "123")
        self.assertIn("Checked 1 device(s): 1 ok, 0 error(s)", stderr)

        # Single device to explicit output_csv file
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / "status.csv"
            stdout2, stderr2 = await self._run_script_main(
                "get-status.py",
                ["192.168.50.63", str(out_file)],
                transport,
            )
            self.assertEqual(stdout2, "")
            self.assertTrue(out_file.is_file())
            file_rows = list(csv.DictReader(io.StringIO(out_file.read_text(encoding="utf-8"))))
            self.assertEqual(len(file_rows), 1)
            self.assertEqual(file_rows[0]["status.wifi.sta_ip"], "192.168.50.63")
            self.assertIn(f"Checked 1 device(s): 1 ok, 0 error(s); wrote {out_file}", stderr2)

    async def test_cloud_report_csv_and_status_enabled_only(self) -> None:
        transport = self._mock_transport()
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_file = Path(tmpdir) / "devices.csv"
            csv_file.write_text(
                "ip,generation,model_or_type,app,id_or_mac,version,auth_enabled,name\n"
                "192.168.50.34,Gen3,S3SW-002P16EU,S2PMG3,id1,2.0.1,False,Desk Accessories\n"
                "192.168.50.63,Gen4,S4SW-001P16EU,S1PMG4,id2,2.0.0,False,Kettle\n",
                encoding="utf-8",
            )
            stdout, stderr = await self._run_script_main(
                "cloud-report.py",
                [str(csv_file), "--status-enabled-only"],
                transport,
            )
            rows = list(csv.DictReader(io.StringIO(stdout)))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["name"], "Kettle")
            self.assertIn(
                "Checked 2 device(s): 2 ok (1 cloud enabled, 1 connected), 0 unsupported, 0 error(s); wrote 1 enabled row(s)",
                stderr,
            )

    async def test_disable_matter_unsupported_is_counted_separately_from_errors(self) -> None:
        transport = self._mock_transport()
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_file = Path(tmpdir) / "devices.csv"
            csv_file.write_text(
                "ip,name,version\n"
                "192.168.50.34,Desk Accessories,2.0.1\n"
                "192.168.50.63,Kettle,2.0.0\n",
                encoding="utf-8",
            )
            stdout, stderr = await self._run_script_main("disable-matter.py", [str(csv_file)], transport)
            rows = list(csv.DictReader(io.StringIO(stdout)))
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[1]["error"], "Matter not supported")
            self.assertIn(
                "Checked 2 device(s): 0 disabled, 1 already disabled, 1 unsupported, 0 error(s)",
                stderr,
            )
            self.assertNotIn("Encountered errors", stderr)

    async def test_update_time_settings_single_device_audit_and_update(self) -> None:
        transport = self._mock_transport()
        stdout, stderr = await self._run_script_main(
            "update-time-settings.py",
            ["192.168.50.63", "-v"],
            transport,
        )
        rows = list(csv.DictReader(io.StringIO(stdout)))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["tz_before"], "America/New_York")
        self.assertEqual(rows[0]["sntp_server_after"], "time.cloudflare.com")
        self.assertIn("Checked 1 device(s): 1 ok, 0 unsupported, 0 error(s)", stderr)

    def test_scan_subnet_parse_args_modes(self) -> None:
        scan = load_script_module("scan-subnet.py")

        # 1 arg: output CSV with default subnet
        a1 = scan.parse_args(["output/devices.csv"])
        self.assertEqual(str(a1.network), "192.168.1.0/24")
        self.assertEqual(a1.output_csv, "output/devices.csv")

        # 2 args: explicit subnet + output CSV
        a2 = scan.parse_args(["192.168.50.0/24", "output/devices.csv"])
        self.assertEqual(str(a2.network), "192.168.50.0/24")
        self.assertEqual(a2.output_csv, "output/devices.csv")

        # 1 arg: explicit subnet -> stdout
        a3 = scan.parse_args(["192.168.50.0/24", "-v"])
        self.assertEqual(str(a3.network), "192.168.50.0/24")
        self.assertIsNone(a3.output_csv)
        self.assertTrue(a3.verbose)

    async def test_scan_subnet_stdout_and_verbose(self) -> None:
        transport = self._mock_transport()
        stdout, stderr = await self._run_script_main(
            "scan-subnet.py",
            ["192.168.50.62/30", "-v"],
            transport,
        )
        rows = list(csv.DictReader(io.StringIO(stdout)))
        # 192.168.50.62/30 has hosts .61/.62? Wait: .60/30 has .61,.62; 192.168.50.63/32 has .63!
        stdout32, stderr32 = await self._run_script_main(
            "scan-subnet.py",
            ["192.168.50.63/32", "-v"],
            transport,
        )
        rows32 = list(csv.DictReader(io.StringIO(stdout32)))
        self.assertEqual(len(rows32), 1)
        self.assertEqual(rows32[0]["ip"], "192.168.50.63")
        self.assertEqual(rows32[0]["name"], "Kettle")
        self.assertIn("[verbose] Scanning 1 host(s) in 192.168.50.63/32", stderr32)
        self.assertIn("[verbose] Discovered 192.168.50.63 (Kettle): Gen4 S4SW-001P16EU", stderr32)
        self.assertIn("Discovered 1 Shelly device(s) on 192.168.50.63/32 (1 with auth disabled)", stderr32)

    def test_scan_mdns_parse_args_browse_time(self) -> None:
        scan = load_script_module("scan-mdns.py")

        a_default = scan.parse_args([])
        self.assertIsNone(a_default.output_csv)
        self.assertEqual(a_default.browse_time, 5.0)

        a_custom = scan.parse_args(["out.csv", "--browse-time", "1.25", "-v"])
        self.assertEqual(a_custom.output_csv, "out.csv")
        self.assertEqual(a_custom.browse_time, 1.25)
        self.assertTrue(a_custom.verbose)

        for bad in ("0", "-1", "abc"):
            with mock.patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit) as cm:
                scan.parse_args(["--browse-time", bad])
            self.assertEqual(cm.exception.code, 2)

    async def test_scan_mdns_dedupes_hosts_probes_shelly_and_reports_errors(self) -> None:
        scan = load_script_module("scan-mdns.py")
        transport = self._mock_transport()

        hosts = {
            "192.168.50.63": scan.MdnsHost(
                ip="192.168.50.63",
                port=80,
                instances=["shelly1pmg4-7c2c6778b920", "Kettle"],
                hostnames=["Kettle.local"],
            ),
            "192.168.50.34": scan.MdnsHost(
                ip="192.168.50.34",
                port=80,
                instances=["Desk Accessories", "shelly2pmg3-b08184f1f168"],
            ),
            "192.168.50.99": scan.MdnsHost(ip="192.168.50.99", port=80, instances=["shellyplus2pm-xyz", "Garage Plug"]),
        }
        fake_browse = mock.AsyncMock(return_value=(hosts, ["Ghost Device"]))

        orig_async_client = httpx.AsyncClient

        def patched_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
            kwargs["transport"] = transport
            return orig_async_client(*args, **kwargs)

        stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(scan, "browse_shelly_services", fake_browse),
            mock.patch("sys.argv", ["scan-mdns.py", "--browse-time", "0.5", "-v"]),
            mock.patch("httpx.AsyncClient", side_effect=patched_client),
            mock.patch("sys.stdout", stdout_buf),
            mock.patch("sys.stderr", stderr_buf),
        ):
            await scan.main()

        fake_browse.assert_awaited_once()
        self.assertEqual(fake_browse.await_args.args[0], 0.5)

        rows = list(csv.DictReader(io.StringIO(stdout_buf.getvalue())))
        self.assertEqual([r["ip"] for r in rows], ["192.168.50.34", "192.168.50.63"])
        self.assertEqual(rows[1]["name"], "Kettle")
        self.assertEqual(rows[1]["generation"], "Gen4")

        stderr = stderr_buf.getvalue()
        self.assertIn("[verbose] Discovered 192.168.50.63 (Kettle): Gen4 S4SW-001P16EU", stderr)
        self.assertIn("Discovered 2 Shelly device(s) via mDNS", stderr)
        self.assertIn("2 error(s)", stderr)
        self.assertIn("  192.168.50.99 (Garage Plug): /shelly: HTTP 500", stderr)
        self.assertIn("  (missing ip) (Ghost Device): mDNS service instance did not resolve", stderr)

    def test_decode_txt_and_instance_label(self) -> None:
        scan = load_script_module("scan-mdns.py")
        self.assertEqual(
            scan._decode_txt({b"gen": b"4", b"app": b"S1PMG4", b"flag": None}),
            {"gen": "4", "app": "S1PMG4", "flag": ""},
        )
        self.assertEqual(scan._instance_label("Kitchen South LEDs._shelly._tcp.local."), "Kitchen South LEDs")

    async def test_missing_csv_exits_nonzero_with_clear_error(self) -> None:
        transport = self._mock_transport()
        for script in (
            "get-status.py",
            "check-for-update.py",
            "wifi-report.py",
            "cloud-report.py",
            "disable-cloud.py",
            "matter-report.py",
            "disable-matter.py",
            "modbus-report.py",
            "disable-modbus.py",
            "update-time-settings.py",
        ):
            with self.assertRaises(SystemExit) as cm:
                await self._run_script_main(script, ["does-not-exist.csv"], transport)
            self.assertEqual(cm.exception.code, 1)

    async def test_error_summary_includes_device_name_label(self) -> None:
        transport = self._mock_transport()
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_file = Path(tmpdir) / "devices.csv"
            csv_file.write_text(
                "ip,name,version\n"
                "192.168.50.63,Kettle,2.0.0\n"
                "192.168.50.99,Garage Plug,2.0.0\n",
                encoding="utf-8",
            )
            stdout, stderr = await self._run_script_main("wifi-report.py", [str(csv_file)], transport)
            rows = list(csv.DictReader(io.StringIO(stdout)))
            self.assertEqual(len(rows), 2)
            self.assertIn("Checked 2 device(s): 1 ok (0 AP enabled), 0 unsupported, 1 error(s)", stderr)
            self.assertIn("Encountered errors for 1 device(s):", stderr)
            self.assertIn("  192.168.50.99 (Garage Plug): Shelly.ListMethods: HTTP 500", stderr)

    async def test_backup_and_restore_reject_csv_and_accept_device_name(self) -> None:
        import base64
        import json
        import zipfile

        # Build a valid unencrypted backup zip in memory
        zip_buf = io.BytesIO()
        manifest = {
            "device_name": "Desk Accessories",
            "model": "S3SW-002P16EU",
            "app_name": "S2PMG3",
            "fw_ver": "2.0.1",
            "encrypt": False,
        }
        with zipfile.ZipFile(zip_buf, "w") as zf:
            zf.writestr("manifest.json", json.dumps(manifest))
            zf.writestr("conf8.json", "{}")
        archive_bytes = zip_buf.getvalue()

        uptime_state = {"uptime": 100, "rebooted": False}

        def backup_restore_handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path == "/shelly":
                return httpx.Response(
                    200,
                    json={
                        "name": "Desk Accessories",
                        "id": "shelly2pmg3-b08184f1f168",
                        "model": "S3SW-002P16EU",
                        "gen": 3,
                        "ver": "2.0.1",
                        "app": "S2PMG3",
                        "auth_en": False,
                    },
                )
            if path == "/rpc/Shelly.ListMethods":
                return httpx.Response(
                    200,
                    json={
                        "methods": [
                            "Shelly.ListMethods",
                            "Shelly.Reboot",
                            "Sys.GetStatus",
                            "Sys.CreateBackup",
                            "Sys.DownloadBackup",
                            "Sys.UploadBackup",
                            "Sys.RestoreBackup",
                        ]
                    },
                )
            if path == "/rpc/Sys.GetStatus":
                return httpx.Response(
                    200,
                    json={
                        "uptime": 5 if uptime_state["rebooted"] else uptime_state["uptime"],
                        "restart_required": False,
                        "backup": {"created": 2000 if uptime_state["rebooted"] else 1000},
                    },
                )
            if path == "/rpc/Sys.CreateBackup":
                return httpx.Response(200, json={})
            if path == "/rpc/Shelly.Reboot":
                uptime_state["rebooted"] = True
                return httpx.Response(200, json={})
            if path == "/rpc/Sys.DownloadBackup":
                b64 = base64.b64encode(archive_bytes).decode("ascii")
                return httpx.Response(200, json={"data": b64, "left": 0})
            if path == "/rpc/Sys.UploadBackup":
                return httpx.Response(200, json={"manifest": manifest})
            if path == "/rpc/Sys.RestoreBackup":
                uptime_state["rebooted"] = True
                return httpx.Response(200, json={})
            return httpx.Response(404)

        transport = httpx.MockTransport(backup_restore_handler)

        async def fake_getaddrinfo(host: str, port: Any, family: int = 0, type: int = 0, *args: Any, **kwargs: Any) -> Any:
            if host == "Desk-Accessories" and family == socket.AF_INET:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.50.34", port))]
            raise socket.gaierror(-2, "Name or service not known")

        loop = mock.MagicMock()
        loop.getaddrinfo = mock.AsyncMock(side_effect=fake_getaddrinfo)

        with tempfile.TemporaryDirectory() as tmpdir, mock.patch("asyncio.get_running_loop", return_value=loop):
            # Reject CSV target on backup-device.py
            with self.assertRaises(SystemExit) as cm:
                await self._run_script_main("backup-device.py", ["devices.csv", tmpdir], transport)
            self.assertEqual(cm.exception.code, 1)

            # Backup by friendly device name with spaces
            b_stdout, b_stderr = await self._run_script_main(
                "backup-device.py",
                ["Desk Accessories", tmpdir, "--reboot-initial-wait", "0", "--reboot-poll-interval", "0.01", "-v"],
                transport,
            )
            saved_zip = Path(b_stdout.strip())
            self.assertTrue(saved_zip.is_file())
            self.assertIn("192-168-50-34_Desk_Accessories_2-0-1.zip", saved_zip.name)
            self.assertIn("[verbose] Resolved target 'Desk Accessories' -> 192.168.50.34 (via hostname 'Desk-Accessories')", b_stderr)
            self.assertIn("Identified device 192.168.50.34 (Desk Accessories) (fw=2.0.1)", b_stderr)

            # Restore by friendly device name with spaces
            uptime_state["rebooted"] = False
            r_stdout, r_stderr = await self._run_script_main(
                "restore-device.py",
                ["Desk Accessories", str(saved_zip), "--reboot-initial-wait", "0", "--reboot-poll-interval", "0.01", "-v"],
                transport,
            )
            self.assertIn("192.168.50.34: restored", r_stdout)
            self.assertIn("Restore complete on 192.168.50.34 (Desk Accessories):", r_stderr)

    async def test_digest_auth_uses_fixed_admin_user_and_cli_rejects_username_flag(self) -> None:
        seen_auth_headers: list[str] = []

        def digest_handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/shelly":
                return httpx.Response(
                    200,
                    json={
                        "name": "Kettle",
                        "id": "shelly1pmg4-7c2c6778b920",
                        "model": "S4SW-001P16EU",
                        "gen": 4,
                        "ver": "2.0.1",
                        "app": "S1PMG4",
                        "auth_en": True,
                    },
                )
            auth_hdr = request.headers.get("Authorization")
            if not auth_hdr:
                return httpx.Response(
                    401,
                    headers={
                        "WWW-Authenticate": (
                            'Digest qop="auth", realm="shelly1pmg4-7c2c6778b920", '
                            'nonce="63709999", algorithm=SHA-256'
                        )
                    },
                )
            seen_auth_headers.append(auth_hdr)
            if request.url.path == "/rpc/Shelly.ListMethods":
                return httpx.Response(200, json={"methods": ["Shelly.ListMethods", "WiFi.GetConfig"]})
            return httpx.Response(
                200,
                json={"ap": {"enable": False}, "sta": {"enable": True, "ssid": "LAN"}, "sta1": {"enable": False}},
            )

        transport = httpx.MockTransport(digest_handler)
        stdout, _ = await self._run_script_main(
            "wifi-report.py",
            ["192.168.50.63", "--password", "secret"],
            transport,
        )
        rows = list(csv.DictReader(io.StringIO(stdout)))
        self.assertEqual(rows[0]["auth_required"], "True")
        self.assertGreaterEqual(len(seen_auth_headers), 1)
        self.assertTrue(all('username="admin"' in h for h in seen_auth_headers))

        # --username flag is no longer accepted
        with mock.patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit) as cm:
            load_script_module("wifi-report.py").parse_args(["192.168.50.63", "--username", "admin"])
        self.assertEqual(cm.exception.code, 2)

    async def test_disable_cloud_reboot_flow_and_unsupported(self) -> None:
        state = {
            "cloud_enabled": True,
            "reboot_called": False,
            "poll_count": 0,
        }

        def handler(request: httpx.Request) -> httpx.Response:
            host = request.url.host
            path = request.url.path

            if host == "192.168.50.34":
                if path == "/rpc/Shelly.ListMethods":
                    return httpx.Response(
                        200,
                        json={"methods": ["Shelly.ListMethods", "Cloud.GetConfig", "Cloud.SetConfig", "Shelly.Reboot", "Sys.GetStatus"]},
                    )
                if path == "/rpc/Cloud.GetConfig":
                    return httpx.Response(200, json={"enable": state["cloud_enabled"]})
                if path == "/rpc/Sys.GetStatus":
                    if not state["reboot_called"]:
                        return httpx.Response(200, json={"uptime": 500, "restart_required": False})
                    state["poll_count"] += 1
                    if state["poll_count"] == 1:
                        return httpx.Response(200, json={"uptime": 502, "restart_required": True})
                    return httpx.Response(200, json={"uptime": 6, "restart_required": False})
                if path == "/rpc/Cloud.SetConfig":
                    state["cloud_enabled"] = False
                    return httpx.Response(200, json={"restart_required": True})
                if path == "/rpc/Shelly.Reboot":
                    state["reboot_called"] = True
                    return httpx.Response(200, json={})

            if host == "192.168.50.63":
                if path == "/rpc/Shelly.ListMethods":
                    return httpx.Response(
                        200,
                        json={"methods": ["Shelly.ListMethods", "Cloud.GetConfig", "Cloud.SetConfig"]},
                    )
                if path == "/rpc/Cloud.GetConfig":
                    return httpx.Response(200, json={"enable": False})

            if host == "192.168.50.99":
                if path == "/rpc/Shelly.ListMethods":
                    return httpx.Response(200, json={"methods": ["Shelly.ListMethods", "Sys.GetConfig"]})

            return httpx.Response(500, text="unexpected mock request")

        transport = httpx.MockTransport(handler)
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_file = Path(tmpdir) / "devices.csv"
            csv_file.write_text(
                "ip,name,version\n"
                "192.168.50.34,Desk Accessories,2.1.0\n"
                "192.168.50.63,Kettle,2.1.0\n"
                "192.168.50.99,Legacy Unit,1.0.0\n",
                encoding="utf-8",
            )
            stdout, stderr = await self._run_script_main(
                "disable-cloud.py",
                [
                    str(csv_file),
                    "--reboot-initial-wait",
                    "0",
                    "--reboot-poll-interval",
                    "0.01",
                    "-v",
                ],
                transport,
            )

        rows = list(csv.DictReader(io.StringIO(stdout)))
        self.assertEqual(len(rows), 3)

        self.assertEqual(rows[0]["cloud_enabled_before"], "True")
        self.assertEqual(rows[0]["cloud_enabled_after"], "False")
        self.assertEqual(rows[0]["set_called"], "True")
        self.assertEqual(rows[0]["changed"], "True")
        self.assertEqual(rows[0]["restart_required"], "True")
        self.assertEqual(rows[0]["rebooted"], "True")
        self.assertEqual(rows[0]["error"], "")

        self.assertEqual(rows[1]["cloud_enabled_before"], "False")
        self.assertEqual(rows[1]["set_called"], "False")
        self.assertEqual(rows[1]["rebooted"], "False")

        self.assertEqual(rows[2]["error"], "Cloud not supported")

        self.assertTrue(state["reboot_called"])
        self.assertIn("restart required after Cloud.SetConfig; rebooting device...", stderr)
        self.assertIn(
            "Checked 3 device(s): 1 disabled (1 rebooted), 1 already disabled, 1 unsupported, 0 error(s)",
            stderr,
        )
        self.assertNotIn("Encountered errors", stderr)

    async def test_matter_report_and_status_enabled_only(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            host = request.url.host
            path = request.url.path
            if host == "192.168.50.34":
                if path == "/rpc/Shelly.ListMethods":
                    return httpx.Response(
                        200,
                        json={"methods": ["Shelly.ListMethods", "Matter.GetConfig", "Matter.GetStatus"]},
                    )
                if path == "/rpc/Matter.GetConfig":
                    return httpx.Response(200, json={"enable": True})
                if path == "/rpc/Matter.GetStatus":
                    return httpx.Response(200, json={"commissionable": True, "num_fabrics": 1})
            if host == "192.168.50.63":
                if path == "/rpc/Shelly.ListMethods":
                    return httpx.Response(
                        200,
                        json={"methods": ["Shelly.ListMethods", "Matter.GetConfig", "Matter.GetStatus"]},
                    )
                if path == "/rpc/Matter.GetConfig":
                    return httpx.Response(200, json={"enable": False})
                if path == "/rpc/Matter.GetStatus":
                    return httpx.Response(200, json={"commissionable": False, "num_fabrics": 0})
            if host == "192.168.50.183":
                if path == "/rpc/Shelly.ListMethods":
                    return httpx.Response(200, json={"methods": ["Shelly.ListMethods", "Sys.GetConfig"]})
            return httpx.Response(500, text="unexpected mock request")

        transport = httpx.MockTransport(handler)
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_file = Path(tmpdir) / "devices.csv"
            csv_file.write_text(
                "ip,name,version\n"
                "192.168.50.34,Desk Accessories,2.2.0\n"
                "192.168.50.63,Kettle,2.2.0\n"
                "192.168.50.183,Living Room Table Lamps,1.7.5\n",
                encoding="utf-8",
            )

            # Full report
            stdout_all, stderr_all = await self._run_script_main(
                "matter-report.py",
                [str(csv_file)],
                transport,
            )
            all_rows = list(csv.DictReader(io.StringIO(stdout_all)))
            self.assertEqual(len(all_rows), 3)
            self.assertEqual(all_rows[0]["matter.enable"], "True")
            self.assertEqual(all_rows[0]["matter.commissionable"], "True")
            self.assertEqual(all_rows[0]["matter.num_fabrics"], "1")
            self.assertEqual(all_rows[1]["matter.enable"], "False")
            self.assertEqual(all_rows[2]["error"], "Matter not supported")
            self.assertIn(
                "Checked 3 device(s): 2 ok (1 matter enabled, 1 commissionable), 1 unsupported, 0 error(s)",
                stderr_all,
            )

            # Filtered with --status-enabled-only
            stdout_en, stderr_en = await self._run_script_main(
                "matter-report.py",
                [str(csv_file), "--status-enabled-only", "-v"],
                transport,
            )
            en_rows = list(csv.DictReader(io.StringIO(stdout_en)))
            self.assertEqual(len(en_rows), 1)
            self.assertEqual(en_rows[0]["ip"], "192.168.50.34")
            self.assertEqual(en_rows[0]["name"], "Desk Accessories")
            self.assertIn("; wrote 1 enabled row(s)", stderr_en)
            self.assertNotIn("Encountered errors", stderr_en)

    async def test_modbus_report_and_disable_modbus_with_reboot_and_unsupported(self) -> None:
        state = {
            "modbus_enabled": True,
            "reboot_called": False,
            "poll_count": 0,
            "unsupported_modbus_calls": 0,
        }

        def handler(request: httpx.Request) -> httpx.Response:
            host = request.url.host
            path = request.url.path

            if host == "192.168.50.189":
                if path == "/rpc/Shelly.ListMethods":
                    return httpx.Response(
                        200,
                        json={"methods": ["Shelly.ListMethods", "Modbus.GetConfig", "Modbus.SetConfig", "Modbus.GetStatus"]},
                    )
                if path == "/rpc/Modbus.GetConfig":
                    return httpx.Response(200, json={"enable": state["modbus_enabled"]})
                if path == "/rpc/Modbus.GetStatus":
                    return httpx.Response(
                        200,
                        json={"enabled": True} if state["modbus_enabled"] else {},
                    )
                if path == "/rpc/Sys.GetStatus":
                    if not state["reboot_called"]:
                        return httpx.Response(200, json={"uptime": 400, "restart_required": False})
                    state["poll_count"] += 1
                    if state["poll_count"] == 1:
                        return httpx.Response(200, json={"uptime": 402, "restart_required": True})
                    return httpx.Response(200, json={"uptime": 5, "restart_required": False})
                if path == "/rpc/Modbus.SetConfig":
                    state["modbus_enabled"] = False
                    return httpx.Response(200, json={"restart_required": True})
                if path == "/rpc/Shelly.Reboot":
                    state["reboot_called"] = True
                    return httpx.Response(200, json={})

            if host == "192.168.50.63":
                if path == "/rpc/Shelly.ListMethods":
                    return httpx.Response(
                        200,
                        json={"methods": ["Shelly.ListMethods", "Modbus.GetConfig", "Modbus.SetConfig", "Modbus.GetStatus"]},
                    )
                if path == "/rpc/Modbus.GetConfig":
                    return httpx.Response(200, json={"enable": False})
                if path == "/rpc/Modbus.GetStatus":
                    return httpx.Response(200, json={})

            if host == "192.168.50.34":
                if path == "/rpc/Shelly.ListMethods":
                    return httpx.Response(
                        200,
                        json={"methods": ["Shelly.ListMethods", "Sys.GetConfig", "WiFi.GetConfig"]},
                    )
                if path.startswith("/rpc/Modbus."):
                    state["unsupported_modbus_calls"] += 1
                    return httpx.Response(500, text="Modbus.* should not be called when absent from ListMethods")

            return httpx.Response(500, text="unexpected mock request")

        transport = httpx.MockTransport(handler)
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_file = Path(tmpdir) / "devices.csv"
            csv_file.write_text(
                "ip,name,version\n"
                "192.168.50.189,East Spigot,2.2.0\n"
                "192.168.50.63,Kettle,2.2.0\n"
                "192.168.50.34,Desk Accessories,2.2.0\n",
                encoding="utf-8",
            )

            # 1) modbus-report.py --status-enabled-only finds only East Spigot
            rep_out, rep_err = await self._run_script_main(
                "modbus-report.py",
                [str(csv_file), "--status-enabled-only"],
                transport,
            )
            rep_rows = list(csv.DictReader(io.StringIO(rep_out)))
            self.assertEqual(len(rep_rows), 1)
            self.assertEqual(rep_rows[0]["ip"], "192.168.50.189")
            self.assertEqual(rep_rows[0]["modbus.enable"], "True")
            self.assertEqual(rep_rows[0]["modbus.enabled"], "True")
            self.assertIn(
                "Checked 3 device(s): 2 ok (1 modbus enabled), 1 unsupported, 0 error(s); wrote 1 enabled row(s)",
                rep_err,
            )

            # 2) disable-modbus.py disables East Spigot (with reboot), skips Kettle, marks Desk Accessories unsupported
            dis_out, dis_err = await self._run_script_main(
                "disable-modbus.py",
                [
                    str(csv_file),
                    "--reboot-initial-wait",
                    "0",
                    "--reboot-poll-interval",
                    "0.01",
                    "-v",
                ],
                transport,
            )
            dis_rows = list(csv.DictReader(io.StringIO(dis_out)))
            self.assertEqual(len(dis_rows), 3)
            self.assertEqual(dis_rows[0]["modbus_enabled_before"], "True")
            self.assertEqual(dis_rows[0]["modbus_enabled_after"], "False")
            self.assertEqual(dis_rows[0]["changed"], "True")
            self.assertEqual(dis_rows[0]["restart_required"], "True")
            self.assertEqual(dis_rows[0]["rebooted"], "True")
            self.assertEqual(dis_rows[1]["set_called"], "False")
            self.assertEqual(dis_rows[2]["error"], "Modbus not supported")
            self.assertEqual(state["unsupported_modbus_calls"], 0)
            self.assertTrue(state["reboot_called"])
            self.assertIn(
                "Checked 3 device(s): 1 disabled (1 rebooted), 1 already disabled, 1 unsupported, 0 error(s)",
                dis_err,
            )

    async def test_backup_and_restore_fail_fast_via_list_methods_when_unsupported(self) -> None:
        import json
        import zipfile

        def pre20_handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path == "/shelly":
                return httpx.Response(
                    200,
                    json={
                        "name": "Old Plus2PM",
                        "id": "shellyplus2pm-3c8a1fe86254",
                        "model": "SNSW-102P16EU",
                        "gen": 2,
                        "ver": "1.7.5",
                        "app": "Plus2PM",
                        "auth_en": False,
                    },
                )
            if path == "/rpc/Shelly.ListMethods":
                return httpx.Response(
                    200,
                    json={"methods": ["Shelly.ListMethods", "Sys.GetStatus", "Sys.GetConfig"]},
                )
            return httpx.Response(500, text="Backup/restore RPCs must not be called when absent from ListMethods")

        transport = httpx.MockTransport(pre20_handler)
        with tempfile.TemporaryDirectory() as tmpdir:
            with self.assertRaises(SystemExit) as cm_b:
                await self._run_script_main("backup-device.py", ["192.168.50.183", tmpdir], transport)
            self.assertEqual(cm_b.exception.code, 1)

            zip_path = Path(tmpdir) / "test.zip"
            manifest = {
                "device_name": "Old Plus2PM",
                "model": "SNSW-102P16EU",
                "app_name": "Plus2PM",
                "fw_ver": "1.7.0",
                "encrypt": False,
            }
            with zipfile.ZipFile(zip_path, "w") as zf:
                zf.writestr("manifest.json", json.dumps(manifest))
                zf.writestr("conf8.json", "{}")

            with self.assertRaises(SystemExit) as cm_r:
                await self._run_script_main("restore-device.py", ["192.168.50.183", str(zip_path)], transport)
            self.assertEqual(cm_r.exception.code, 1)

    async def test_check_for_update_and_get_status_use_live_firmware_version_not_stale_csv(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path == "/shelly":
                return httpx.Response(
                    200,
                    json={
                        "name": "Kevin's Bedside Lamp",
                        "id": "shelly1minig4-a085e3bf4d78",
                        "model": "S4SW-001X8EU",
                        "gen": 4,
                        "ver": "2.2.0",
                        "app": "Mini1G4",
                        "auth_en": True,
                    },
                )
            if path == "/rpc/Shelly.CheckForUpdate":
                return httpx.Response(200, json={"stable": {"version": "2.3.0"}})
            if path == "/rpc/Shelly.GetStatus":
                return httpx.Response(200, json={"sys": {"uptime": 99}})
            return httpx.Response(500, text="unexpected mock request")

        transport = httpx.MockTransport(handler)
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_file = Path(tmpdir) / "devices.csv"
            # CSV contains stale version 2.0.1 and old name
            csv_file.write_text(
                "ip,generation,model_or_type,app,id_or_mac,version,auth_enabled,name\n"
                "192.168.50.120,Gen4,S4SW-001X8EU,Mini1G4,shelly1minig4-a085e3bf4d78,2.0.1,False,Old Lamp Name\n",
                encoding="utf-8",
            )

            u_stdout, u_stderr = await self._run_script_main("check-for-update.py", [str(csv_file)], transport)
            u_rows = list(csv.DictReader(io.StringIO(u_stdout)))
            self.assertEqual(len(u_rows), 1)
            self.assertEqual(u_rows[0]["current_firmware_version"], "2.2.0")
            self.assertEqual(u_rows[0]["available_firmware_version"], "2.3.0")
            self.assertEqual(u_rows[0]["name"], "Kevin's Bedside Lamp")
            self.assertIn("192.168.50.120 (Kevin's Bedside Lamp): update-available (2.2.0 -> 2.3.0)", u_stderr)
            self.assertNotIn("2.0.1", u_stderr)

            s_stdout, _ = await self._run_script_main("get-status.py", [str(csv_file)], transport)
            s_rows = list(csv.DictReader(io.StringIO(s_stdout)))
            self.assertEqual(s_rows[0]["version"], "2.2.0")
            self.assertEqual(s_rows[0]["name"], "Kevin's Bedside Lamp")
            self.assertEqual(s_rows[0]["auth_enabled"], "True")

    async def test_update_time_settings_list_timezones_pagination_caching_and_validation(self) -> None:
        calls = {"list_tz": 0, "set_config": 0}
        tz_page_1 = ["Africa/Abidjan", "America/Chicago", "America/Denver"]
        tz_page_2 = ["America/Los_Angeles", "America/New_York", "UTC"]

        def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path == "/shelly":
                return httpx.Response(
                    200,
                    json={
                        "name": "Kettle",
                        "id": "shelly1pmg4-7c2c6778b920",
                        "model": "S4SW-001P16EU",
                        "gen": 4,
                        "ver": "2.2.0",
                        "app": "S1PMG4",
                        "auth_en": False,
                    },
                )
            if path == "/rpc/Shelly.ListMethods":
                return httpx.Response(
                    200,
                    json={
                        "methods": [
                            "Shelly.ListMethods",
                            "Shelly.ListTimezones",
                            "Sys.GetConfig",
                            "Sys.SetConfig",
                        ]
                    },
                )
            if path == "/rpc/Shelly.ListTimezones":
                calls["list_tz"] += 1
                offset = int(request.url.params.get("offset", "0"))
                if offset == 0:
                    return httpx.Response(200, json={"timezones": tz_page_1, "offset": 0, "total": 6})
                return httpx.Response(200, json={"timezones": tz_page_2, "offset": 3, "total": 6})
            if path == "/rpc/Sys.GetConfig":
                return httpx.Response(
                    200,
                    json={
                        "location": {"tz": "UTC", "lat": 40.7128, "lon": -74.006},
                        "sntp": {"server": "time.cloudflare.com"},
                    },
                )
            if path == "/rpc/Sys.SetConfig":
                calls["set_config"] += 1
                return httpx.Response(200, json={"restart_required": False})
            return httpx.Response(500, text="unexpected mock request")

        transport = httpx.MockTransport(handler)

        # 1) --list-timezones fetches both pages and prints all 6 timezones
        lt_out, lt_err = await self._run_script_main(
            "update-time-settings.py",
            ["192.168.50.63", "--list-timezones"],
            transport,
        )
        self.assertEqual(lt_out.strip().splitlines(), tz_page_1 + tz_page_2)
        self.assertIn("Listed 6 supported timezone(s) from 192.168.50.63 (Kettle)", lt_err)

        # 2) Invalid --tz across a 2-device CSV of identical model/fw fetches ListTimezones once (2 pages),
        #    suggests 'America/New_York', and NEVER calls Sys.SetConfig!
        calls["list_tz"] = 0
        calls["set_config"] = 0
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_file = Path(tmpdir) / "devices.csv"
            csv_file.write_text(
                "ip,model_or_type,version,name\n"
                "192.168.50.63,S4SW-001P16EU,2.2.0,Kettle\n"
                "192.168.50.164,S4SW-001P16EU,2.2.0,Kitchen North LEDs\n",
                encoding="utf-8",
            )
            bad_out, bad_err = await self._run_script_main(
                "update-time-settings.py",
                [str(csv_file), "--tz", "America/New_Yrok"],
                transport,
            )
        bad_rows = list(csv.DictReader(io.StringIO(bad_out)))
        self.assertEqual(calls["set_config"], 0)
        self.assertEqual(calls["list_tz"], 2)  # 2 pages total, shared across both devices via cache
        self.assertEqual(bad_rows[0]["set_called"], "False")
        self.assertIn("did you mean: America/New_York?", bad_rows[0]["error"])
        self.assertIn("Checked 2 device(s): 0 updated, 0 unchanged, 0 unsupported, 2 error(s)", bad_err)

    async def test_ble_report_config_status_scripts_kvs_compliance_and_unsupported(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            host = request.url.host
            path = request.url.path
            key = request.url.params.get("key")

            if host == "192.168.50.250":
                # v2.2.0 proxy with KVS is_ble_proxy="1"
                if path == "/rpc/Shelly.ListMethods":
                    return httpx.Response(
                        200,
                        json={
                            "methods": [
                                "Shelly.ListMethods",
                                "BLE.GetConfig",
                                "BLE.GetStatus",
                                "Script.List",
                                "KVS.Get",
                            ]
                        },
                    )
                if path == "/rpc/BLE.GetConfig":
                    return httpx.Response(200, json={"rpc": {"enable": False}})
                if path == "/rpc/BLE.GetStatus":
                    return httpx.Response(
                        200,
                        json={"addr": "b0:81:84:ef:0c:c2,p", "flags": ["scanning"]},
                    )
                if path == "/rpc/Script.List":
                    return httpx.Response(
                        200,
                        json={
                            "scripts": [
                                {
                                    "id": 1,
                                    "name": "aioshelly_ble_integration",
                                    "enable": False,
                                    "running": True,
                                },
                                {
                                    "id": 2,
                                    "name": "mqtt-discovery-self.shelly.js",
                                    "enable": True,
                                    "running": True,
                                },
                            ]
                        },
                    )
                if path == "/rpc/KVS.Get" and key == "is_ble_proxy":
                    return httpx.Response(200, json={"etag": "abc", "value": "1"})
                if path == "/rpc/KVS.Get":
                    return httpx.Response(
                        500,
                        json={"code": -105, "message": f"Argument 'key', value '{key}' not found!"},
                    )

            if host == "192.168.50.117":
                # v1.7.6 proxy without KVS key
                if path == "/rpc/Shelly.ListMethods":
                    return httpx.Response(
                        200,
                        json={
                            "methods": [
                                "Shelly.ListMethods",
                                "BLE.GetConfig",
                                "BLE.GetStatus",
                                "Script.List",
                                "KVS.Get",
                            ]
                        },
                    )
                if path == "/rpc/BLE.GetConfig":
                    return httpx.Response(
                        200,
                        json={"enable": True, "rpc": {"enable": False}, "observer": {"enable": True}},
                    )
                if path == "/rpc/BLE.GetStatus":
                    return httpx.Response(200, json={})
                if path == "/rpc/Script.List":
                    return httpx.Response(
                        200,
                        json={
                            "scripts": [
                                {
                                    "id": 1,
                                    "name": "aioshelly_ble_integration",
                                    "enable": False,
                                    "running": True,
                                }
                            ]
                        },
                    )
                if path == "/rpc/KVS.Get":
                    return httpx.Response(
                        500,
                        json={"code": -105, "message": f"Argument 'key', value '{key}' not found!"},
                    )

            if host == "192.168.50.120":
                # v2.2.0 proxy with KVS is_ble_proxy="0" (not 1/true -> non-compliant)
                if path == "/rpc/Shelly.ListMethods":
                    return httpx.Response(
                        200,
                        json={
                            "methods": [
                                "Shelly.ListMethods",
                                "BLE.GetConfig",
                                "BLE.GetStatus",
                                "Script.List",
                                "KVS.Get",
                            ]
                        },
                    )
                if path == "/rpc/BLE.GetConfig":
                    return httpx.Response(200, json={"rpc": {"enable": False}})
                if path == "/rpc/BLE.GetStatus":
                    return httpx.Response(
                        200,
                        json={"addr": "a0:85:e3:bf:4d:7a,p", "flags": ["advertising", "scanning"]},
                    )
                if path == "/rpc/Script.List":
                    return httpx.Response(
                        200,
                        json={
                            "scripts": [
                                {
                                    "id": 1,
                                    "name": "aioshelly_ble_integration",
                                    "enable": False,
                                    "running": True,
                                }
                            ]
                        },
                    )
                if path == "/rpc/KVS.Get" and key == "is_ble_proxy":
                    return httpx.Response(200, json={"etag": "def", "value": "0"})

            if host == "192.168.50.121":
                # v2.2.0 proxy with KVS is_ble_proxy=True (boolean true -> compliant)
                if path == "/rpc/Shelly.ListMethods":
                    return httpx.Response(
                        200,
                        json={
                            "methods": [
                                "Shelly.ListMethods",
                                "BLE.GetConfig",
                                "BLE.GetStatus",
                                "Script.List",
                                "KVS.Get",
                            ]
                        },
                    )
                if path == "/rpc/BLE.GetConfig":
                    return httpx.Response(200, json={"rpc": {"enable": False}})
                if path == "/rpc/BLE.GetStatus":
                    return httpx.Response(200, json={"addr": "28:37:2f:25:c5:a6,p", "flags": ["scanning"]})
                if path == "/rpc/Script.List":
                    return httpx.Response(
                        200,
                        json={
                            "scripts": [
                                {
                                    "id": 1,
                                    "name": "aioshelly_ble_integration",
                                    "enable": False,
                                    "running": True,
                                }
                            ]
                        },
                    )
                if path == "/rpc/KVS.Get" and key == "is_ble_proxy":
                    return httpx.Response(200, json={"etag": "ghi", "value": True})

            if host == "192.168.50.34":
                # Not a BLE proxy (no BLE script)
                if path == "/rpc/Shelly.ListMethods":
                    return httpx.Response(
                        200,
                        json={
                            "methods": [
                                "Shelly.ListMethods",
                                "BLE.GetConfig",
                                "BLE.GetStatus",
                                "Script.List",
                                "KVS.Get",
                            ]
                        },
                    )
                if path == "/rpc/BLE.GetConfig":
                    return httpx.Response(200, json={"rpc": {"enable": False}})
                if path == "/rpc/BLE.GetStatus":
                    return httpx.Response(200, json={"addr": "b0:81:84:f1:f1:6a,p"})
                if path == "/rpc/Script.List":
                    return httpx.Response(
                        200,
                        json={
                            "scripts": [
                                {
                                    "id": 1,
                                    "name": "table_lamp_sync.js",
                                    "enable": True,
                                    "running": True,
                                }
                            ]
                        },
                    )
                if path == "/rpc/KVS.Get":
                    return httpx.Response(
                        500,
                        json={"code": -105, "message": f"Argument 'key', value '{key}' not found!"},
                    )

            if host == "192.168.50.99":
                # BLE unsupported
                if path == "/rpc/Shelly.ListMethods":
                    return httpx.Response(200, json={"methods": ["Shelly.ListMethods", "WiFi.GetConfig"]})

            return httpx.Response(500, text=f"unexpected mock request: {request.url}")

        transport = httpx.MockTransport(handler)

        with tempfile.TemporaryDirectory() as tmpdir:
            csv_file = Path(tmpdir) / "devices.csv"
            csv_file.write_text(
                "ip,generation,version,name\n"
                "192.168.50.250,Gen3,2.2.0,Dogwood Lights\n"
                "192.168.50.117,Gen2,1.7.6,Shed Network\n"
                "192.168.50.120,Gen4,2.2.0,Bedside Lamp\n"
                "192.168.50.121,Gen3,2.2.0,UPS Network\n"
                "192.168.50.34,Gen3,2.2.0,Desk Accessories\n"
                "192.168.50.99,Gen2,1.7.6,No BLE Device\n",
                encoding="utf-8",
            )

            # 1) Without --proxy-exception-key: all 4 running proxies are non-compliant
            out_no_key, err_no_key = await self._run_script_main(
                "ble-report.py",
                [str(csv_file)],
                transport,
            )
            rows_no_key = {r["ip"]: r for r in csv.DictReader(io.StringIO(out_no_key))}
            self.assertEqual(rows_no_key["192.168.50.250"]["ble_proxy.compliant"], "False")
            self.assertEqual(rows_no_key["192.168.50.117"]["ble_proxy.compliant"], "False")
            self.assertEqual(rows_no_key["192.168.50.120"]["ble_proxy.compliant"], "False")
            self.assertEqual(rows_no_key["192.168.50.121"]["ble_proxy.compliant"], "False")
            self.assertEqual(rows_no_key["192.168.50.34"]["ble_proxy.compliant"], "True")
            self.assertEqual(rows_no_key["192.168.50.34"]["ble_script.installed"], "False")
            self.assertEqual(rows_no_key["192.168.50.99"]["error"], "BLE not supported")
            self.assertIn(
                "Checked 6 device(s): 5 ok (4 BLE proxy running, 4 non-compliant), 1 unsupported, 0 error(s)",
                err_no_key,
            )

            # 2) With --proxy-exception-key is_ble_proxy: .250 ("1") and .121 (True) are compliant;
            #    .117 (missing key) and .120 ("0") remain non-compliant
            out_with_key, err_with_key = await self._run_script_main(
                "ble-report.py",
                [str(csv_file), "--proxy-exception-key", "is_ble_proxy"],
                transport,
            )
            rows_with_key = {r["ip"]: r for r in csv.DictReader(io.StringIO(out_with_key))}
            self.assertEqual(rows_with_key["192.168.50.250"]["ble_proxy.compliant"], "True")
            self.assertEqual(rows_with_key["192.168.50.250"]["ble_proxy.exception_value"], "1")
            self.assertEqual(rows_with_key["192.168.50.250"]["ble.flags"], "scanning")
            self.assertEqual(rows_with_key["192.168.50.121"]["ble_proxy.compliant"], "True")
            self.assertEqual(rows_with_key["192.168.50.121"]["ble_proxy.exception_value"], "True")
            self.assertEqual(rows_with_key["192.168.50.117"]["ble_proxy.compliant"], "False")
            self.assertEqual(rows_with_key["192.168.50.117"]["ble.enable"], "True")
            self.assertEqual(rows_with_key["192.168.50.117"]["ble.observer.enable"], "True")
            self.assertEqual(rows_with_key["192.168.50.117"]["error"], "")
            self.assertEqual(rows_with_key["192.168.50.120"]["ble_proxy.compliant"], "False")
            self.assertEqual(rows_with_key["192.168.50.120"]["ble_proxy.exception_value"], "0")
            self.assertEqual(rows_with_key["192.168.50.120"]["ble.flags"], "advertising,scanning")
            self.assertIn(
                "Checked 6 device(s): 5 ok (4 BLE proxy running, 2 non-compliant), 1 unsupported, 0 error(s)",
                err_with_key,
            )

            # 3) With --non-compliant-only: only the 2 non-compliant rows are written
            out_filtered, err_filtered = await self._run_script_main(
                "ble-report.py",
                [str(csv_file), "--proxy-exception-key", "is_ble_proxy", "--non-compliant-only"],
                transport,
            )
            filtered_rows = list(csv.DictReader(io.StringIO(out_filtered)))
            self.assertEqual([r["ip"] for r in filtered_rows], ["192.168.50.117", "192.168.50.120"])
            self.assertIn("wrote 2 non-compliant row(s)", err_filtered)

    async def test_mqtt_report_config_status_filter_and_unsupported(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            host = request.url.host
            path = request.url.path

            if host == "192.168.50.250":
                if path == "/rpc/Shelly.ListMethods":
                    return httpx.Response(
                        200,
                        json={"methods": ["Shelly.ListMethods", "MQTT.GetConfig", "MQTT.GetStatus"]},
                    )
                if path == "/rpc/MQTT.GetConfig":
                    return httpx.Response(
                        200,
                        json={
                            "enable": True,
                            "server": "192.168.50.113:1883",
                            "client_id": "dogwood-lights",
                            "user": "mqtt_user",
                            "ssl_ca": None,
                            "topic_prefix": "dogwood-lights",
                            "rpc_ntf": False,
                            "status_ntf": True,
                            "use_client_cert": False,
                            "enable_rpc": True,
                            "enable_control": True,
                        },
                    )
                if path == "/rpc/MQTT.GetStatus":
                    return httpx.Response(200, json={"connected": True})

            if host == "192.168.50.34":
                if path == "/rpc/Shelly.ListMethods":
                    return httpx.Response(
                        200,
                        json={"methods": ["Shelly.ListMethods", "MQTT.GetConfig", "MQTT.GetStatus"]},
                    )
                if path == "/rpc/MQTT.GetConfig":
                    return httpx.Response(
                        200,
                        json={
                            "enable": False,
                            "server": None,
                            "client_id": None,
                            "user": None,
                            "ssl_ca": "ca.pem",
                            "topic_prefix": None,
                            "rpc_ntf": True,
                            "status_ntf": False,
                            "use_client_cert": False,
                            "enable_rpc": True,
                            "enable_control": False,
                        },
                    )
                if path == "/rpc/MQTT.GetStatus":
                    return httpx.Response(200, json={"connected": False})

            if host == "192.168.50.99":
                if path == "/rpc/Shelly.ListMethods":
                    return httpx.Response(200, json={"methods": ["Shelly.ListMethods", "WiFi.GetConfig"]})

            return httpx.Response(500, text=f"unexpected mock request: {request.url}")

        transport = httpx.MockTransport(handler)

        with tempfile.TemporaryDirectory() as tmpdir:
            csv_file = Path(tmpdir) / "devices.csv"
            csv_file.write_text(
                "ip,generation,version,name\n"
                "192.168.50.250,Gen3,2.2.0,Dogwood Lights\n"
                "192.168.50.34,Gen3,2.2.0,Desk Accessories\n"
                "192.168.50.99,Gen2,1.7.6,No MQTT Device\n",
                encoding="utf-8",
            )

            stdout, stderr = await self._run_script_main("mqtt-report.py", [str(csv_file)], transport)
            rows = {r["ip"]: r for r in csv.DictReader(io.StringIO(stdout))}
            self.assertEqual(rows["192.168.50.250"]["mqtt.enable"], "True")
            self.assertEqual(rows["192.168.50.250"]["mqtt.connected"], "True")
            self.assertEqual(rows["192.168.50.250"]["mqtt.server"], "192.168.50.113:1883")
            self.assertEqual(rows["192.168.50.250"]["mqtt.ssl_ca"], "")
            self.assertEqual(rows["192.168.50.250"]["mqtt.enable_rpc"], "True")
            self.assertEqual(rows["192.168.50.34"]["mqtt.enable"], "False")
            self.assertEqual(rows["192.168.50.34"]["mqtt.connected"], "False")
            self.assertEqual(rows["192.168.50.34"]["mqtt.ssl_ca"], "ca.pem")
            self.assertEqual(rows["192.168.50.99"]["error"], "MQTT not supported")
            self.assertIn(
                "Checked 3 device(s): 2 ok (1 mqtt enabled, 1 connected), 1 unsupported, 0 error(s)",
                stderr,
            )

            stdout_filtered, stderr_filtered = await self._run_script_main(
                "mqtt-report.py",
                [str(csv_file), "--status-disabled-only"],
                transport,
            )
            filtered_rows = list(csv.DictReader(io.StringIO(stdout_filtered)))
            self.assertEqual([r["ip"] for r in filtered_rows], ["192.168.50.34"])
            self.assertIn("wrote 1 disabled row(s)", stderr_filtered)

    async def test_survey_methods_counts_methods_across_fleet(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            host = request.url.host
            path = request.url.path
            if path == "/rpc/Shelly.ListMethods":
                if host == "192.168.50.1":
                    return httpx.Response(
                        200, json={"methods": ["Shelly.ListMethods", "MQTT.GetConfig", "Switch.Set"]}
                    )
                if host == "192.168.50.2":
                    return httpx.Response(200, json={"methods": ["Shelly.ListMethods", "MQTT.GetConfig"]})
                if host == "192.168.50.3":
                    return httpx.Response(401)
            return httpx.Response(500, text=f"unexpected mock request: {request.url}")

        transport = httpx.MockTransport(handler)

        with tempfile.TemporaryDirectory() as tmpdir:
            csv_file = Path(tmpdir) / "devices.csv"
            csv_file.write_text(
                "ip,generation,version,name\n"
                "192.168.50.1,Gen3,2.2.0,One\n"
                "192.168.50.2,Gen2,1.7.6,Two\n"
                "192.168.50.3,Gen3,2.2.0,Locked\n"
                "192.168.50.4,Gen1,1.14.0,Old\n",
                encoding="utf-8",
            )

            with mock.patch.dict("os.environ", {}, clear=False) as env:
                env.pop("SHELLY_PWD", None)
                stdout, stderr = await self._run_script_main("survey-methods.py", [str(csv_file)], transport)
            rows = list(csv.DictReader(io.StringIO(stdout)))
            self.assertEqual(
                rows,
                [
                    {"MethodName": "MQTT.GetConfig", "InstanceCount": "2"},
                    {"MethodName": "Shelly.ListMethods", "InstanceCount": "2"},
                    {"MethodName": "Switch.Set", "InstanceCount": "1"},
                ],
            )
            self.assertIn(
                "Checked 4 device(s): 2 ok, 1 unsupported, 1 error(s); 3 distinct method(s)", stderr
            )
            self.assertIn("192.168.50.3 (Locked)", stderr)

            out_file = Path(tmpdir) / "methods.csv"
            stdout_file, stderr_file = await self._run_script_main(
                "survey-methods.py", [str(csv_file), str(out_file)], transport
            )
            self.assertEqual(stdout_file, "")
            self.assertIn(f"wrote {out_file}", stderr_file)
            self.assertEqual(len(list(csv.DictReader(out_file.open()))), 3)

    async def test_devices_by_methods_report_live_cache_and_file_output(self) -> None:
        calls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            host = request.url.host
            path = request.url.path
            calls.append(f"{host}{path}")
            if path == "/rpc/Shelly.ListMethods":
                if host == "192.168.50.1":
                    return httpx.Response(
                        200,
                        json={"methods": ["Shelly.ListMethods", "Switch.Set", "BLE.GetStatus"]},
                    )
                if host == "192.168.50.2":
                    return httpx.Response(
                        200,
                        json={"methods": ["Shelly.ListMethods", "BLE.GetStatus"]},
                    )
                if host == "192.168.50.3":
                    return httpx.Response(401)
            return httpx.Response(500, text=f"unexpected mock request: {request.url}")

        transport = httpx.MockTransport(handler)

        with tempfile.TemporaryDirectory() as tmpdir:
            csv_file = Path(tmpdir) / "devices.csv"
            csv_file.write_text(
                "ip,generation,model_or_type,app,id_or_mac,version,auth_enabled,name\n"
                "192.168.50.1,Gen3,S3SW-001P16EU,S1PMG3,shelly1,2.2.0,True,Desk\n"
                "192.168.50.2,Gen2,SNSW-001X16EU,Plus1,shelly2,1.7.6,False,Lamp\n"
                "192.168.50.3,Gen3,S3SW-001P16EU,S1PMG3,shelly3,2.2.0,True,Locked\n"
                "192.168.50.4,Gen1,SHSW-1,,shelly4,1.14.0,False,Old\n",
                encoding="utf-8",
            )
            cache_file = Path(tmpdir) / "methods_cache.json"

            # First run populates cache and matches case-insensitively
            with mock.patch.dict("os.environ", {}, clear=False) as env:
                env.pop("SHELLY_PWD", None)
                stdout, stderr = await self._run_script_main(
                    "devices-by-methods-report.py",
                    [str(csv_file), "ble.getstatus", "--cache", str(cache_file)],
                    transport,
                )
            rows = list(csv.DictReader(io.StringIO(stdout)))
            self.assertEqual([r["ip"] for r in rows], ["192.168.50.1", "192.168.50.2"])
            self.assertEqual([r["name"] for r in rows], ["Desk", "Lamp"])
            self.assertIn(
                "Checked 4 device(s) for 'ble.getstatus': 2 matched, 0 not matched, "
                "1 unsupported, 1 error(s), 0 cached",
                stderr,
            )
            self.assertIn("192.168.50.3 (Locked)", stderr)
            self.assertTrue(cache_file.exists())

            # Second run for a different method uses cache for 192.168.50.1, .2, and .4
            calls.clear()
            out_file = Path(tmpdir) / "switches.csv"
            with mock.patch.dict("os.environ", {}, clear=False) as env:
                env.pop("SHELLY_PWD", None)
                stdout2, stderr2 = await self._run_script_main(
                    "devices-by-methods-report.py",
                    [str(csv_file), "Switch.Set", str(out_file), "--cache", str(cache_file)],
                    transport,
                )
            self.assertEqual(stdout2, "")
            # Only the previously errored device (192.168.50.3) should be queried live
            self.assertEqual(calls, ["192.168.50.3/rpc/Shelly.ListMethods"])
            self.assertIn("1 matched, 1 not matched, 1 unsupported, 1 error(s), 3 cached", stderr2)
            self.assertIn(f"wrote {out_file}", stderr2)
            with out_file.open(encoding="utf-8") as f:
                file_rows = list(csv.DictReader(f))
            self.assertEqual([r["ip"] for r in file_rows], ["192.168.50.1"])

            # --refresh-cache forces live queries even for cached devices
            calls.clear()
            with mock.patch.dict("os.environ", {}, clear=False) as env:
                env.pop("SHELLY_PWD", None)
                await self._run_script_main(
                    "devices-by-methods-report.py",
                    [str(csv_file), "Switch.Set", "--cache", str(cache_file), "--refresh-cache"],
                    transport,
                )
            self.assertEqual(
                sorted(calls),
                [
                    "192.168.50.1/rpc/Shelly.ListMethods",
                    "192.168.50.2/rpc/Shelly.ListMethods",
                    "192.168.50.3/rpc/Shelly.ListMethods",
                ],
            )


if __name__ == "__main__":
    unittest.main()
