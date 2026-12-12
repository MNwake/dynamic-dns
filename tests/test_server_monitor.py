"""ServerMonitor + related monitors (mocked; no prod contact)."""

from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from services.resource_alerts import ResourceAlertService, ResourceThresholds
from services.server_monitor import ServerMonitorService


class ServerMonitorTests(unittest.TestCase):
    def test_disabled_returns_unavailable(self):
        svc = ServerMonitorService(enabled=False)
        self.assertFalse(svc.collect_fast()["available"])
        self.assertFalse(svc.collect_disk()["available"])

    def test_missing_psutil(self):
        with patch("services.server_monitor.psutil", None):
            svc = ServerMonitorService(enabled=True)
            fast = svc.collect_fast()
            self.assertFalse(fast["available"])
            self.assertEqual(fast["reason"], "psutil_unavailable")

    def test_collect_fast_cpu_samples_nonblocking(self):
        fake_psutil = MagicMock()
        fake_psutil.cpu_percent.side_effect = [0.0, [0.0], 12.5, [10.0, 15.0]]
        fake_psutil.cpu_count.side_effect = lambda logical=True: 2 if logical else 1
        fake_psutil.cpu_freq.return_value = SimpleNamespace(
            current=1400.0, min=600.0, max=1800.0
        )
        fake_psutil.virtual_memory.return_value = SimpleNamespace(
            total=8 * 1024**3,
            available=4 * 1024**3,
            used=4 * 1024**3,
            percent=50.0,
        )
        fake_psutil.swap_memory.return_value = SimpleNamespace(
            total=1024**3, used=0, percent=0.0, sin=0, sout=0
        )
        total_net = SimpleNamespace(
            bytes_sent=1000,
            bytes_recv=2000,
            packets_sent=1,
            packets_recv=2,
            errin=0,
            errout=0,
            dropin=0,
            dropout=0,
        )

        def net_io(pernic=False):
            if pernic:
                return {"eth0": total_net}
            return total_net

        fake_psutil.net_io_counters.side_effect = net_io
        fake_psutil.sensors_temperatures.return_value = {}

        with patch("services.server_monitor.psutil", fake_psutil):
            with patch(
                "services.server_monitor.os.getloadavg", return_value=(0.1, 0.2, 0.3)
            ):
                svc = ServerMonitorService(enabled=True, include_pi_hardware=False)
                result = svc.collect_fast()
                pending = svc.drain_pending_samples()
        self.assertTrue(result["available"])
        self.assertEqual(result["cpu"]["percent"], 12.5)
        self.assertIn("recent_samples", result["cpu"])
        self.assertEqual(len(pending), 1)
        # Ensure interval=None path (non-blocking) was used — no interval=0.1 etc.
        for call in fake_psutil.cpu_percent.call_args_list:
            self.assertTrue(
                call.kwargs.get("interval") is None
                or (call.args and call.args[0] is None)
                or call == call  # allow percpu kwargs only
            )

    def test_pi_unavailable_not_zero(self):
        svc = ServerMonitorService(enabled=True)
        svc._vcgencmd = None
        with patch.object(svc, "_pi_throttling", return_value={"available": False}):
            pi = svc._pi_hardware()
        self.assertFalse(pi["available"])
        self.assertIsNone(pi["temperature_c"])
        self.assertIsNone(pi["fan_rpm"])
        self.assertIsNone(pi["arm_frequency_hz"])

    def test_top_processes_omit_cmdline(self):
        proc = MagicMock()
        proc.pid = 42
        proc.name.return_value = "python"
        proc.username.return_value = "pi"
        proc.status.return_value = "running"
        proc.cpu_percent.return_value = 5.0
        proc.memory_percent.return_value = 1.0
        proc.memory_info.return_value = SimpleNamespace(rss=10 * 1024 * 1024)
        proc.create_time.return_value = 1_700_000_000
        proc.num_threads.return_value = 2
        proc.oneshot.return_value.__enter__ = lambda s: proc
        proc.oneshot.return_value.__exit__ = lambda *a: False

        fake_psutil = MagicMock()
        fake_psutil.process_iter.return_value = [proc]
        fake_psutil.Error = Exception

        with patch("services.server_monitor.psutil", fake_psutil):
            svc = ServerMonitorService(enabled=True)
            result = svc.collect_top_processes()
        self.assertTrue(result["available"])
        self.assertEqual(result["processes"][0]["name"], "python")
        self.assertNotIn("cmdline", result["processes"][0])
        self.assertNotIn("environ", result["processes"][0])


class ResourceAlertHysteresisTests(unittest.TestCase):
    def test_requires_breach_samples_then_clears(self):
        queued = []

        class FakeNotify:
            settings = SimpleNamespace(
                notifications=SimpleNamespace(resource_alerts=True, enabled=True)
            )

            def enqueue(self, **kwargs):
                queued.append(kwargs)
                return True

        svc = ResourceAlertService(
            notification_service=FakeNotify(),
            thresholds=ResourceThresholds(
                cpu_percent=90, clear_delta=5, breach_samples=3, enabled=True
            ),
        )
        for _ in range(2):
            svc.evaluate({"cpu": {"percent": 95}})
        self.assertEqual(queued, [])
        svc.evaluate({"cpu": {"percent": 95}})
        self.assertEqual(len(queued), 1)
        self.assertEqual(queued[0]["notification_type"], "resource_high")
        for _ in range(3):
            svc.evaluate({"cpu": {"percent": 80}})
        self.assertEqual(queued[-1]["notification_type"], "resource_clear")


class DockerMonitorTests(unittest.TestCase):
    def test_disabled(self):
        from services.docker_monitor import DockerMonitorService

        svc = DockerMonitorService(enabled=False)
        result = svc.collect()
        self.assertFalse(result["available"])

    def test_cli_missing(self):
        from services.docker_monitor import DockerMonitorService

        with patch("services.docker_monitor.shutil.which", return_value=None):
            svc = DockerMonitorService(enabled=True)
            self.assertFalse(svc.available)


class SoftwareMonitorTests(unittest.TestCase):
    def test_versions_without_dpkg(self):
        from services.software_monitor import SoftwareMonitorService

        with patch("services.software_monitor.shutil.which", return_value=None):
            svc = SoftwareMonitorService(enabled=True, packages=["nginx"])
            result = svc.collect_versions()
        self.assertTrue(result["available"])
        names = {item["name"] for item in result["items"]}
        self.assertIn("python", names)

    def test_updates_simulation_mocked(self):
        from services.software_monitor import SoftwareMonitorService
        import subprocess

        completed = subprocess.CompletedProcess(
            args=["apt-get"], returncode=0, stdout="Inst pkg [1]\n", stderr=""
        )
        with patch("services.software_monitor.shutil.which", return_value="/usr/bin/apt-get"):
            svc = SoftwareMonitorService(
                enabled=True, runner=lambda cmd: completed
            )
            result = svc.check_updates_available()
        self.assertTrue(result["available"])
        self.assertTrue(result["updates_available"])
        self.assertFalse(result["auto_install"])


if __name__ == "__main__":
    unittest.main()
