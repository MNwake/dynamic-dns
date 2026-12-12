"""Read-only host metrics via psutil and Linux sysfs/proc/vcgencmd.

Unavailable hardware metrics are null/omitted — never coerced to 0.
CPU uses non-blocking consecutive samples (psutil interval=None).
"""

from __future__ import annotations

import logging
import os
import platform
import re
import shutil
import socket
import subprocess
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Deque, Optional

logger = logging.getLogger(__name__)

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore

_SAFE_VCGENCMD = re.compile(r"^[a-zA-Z0-9_.= -]+$")
_VC_ALLOWED = {
    "measure_temp",
    "get_throttled",
    "measure_clock arm",
    "measure_clock core",
    "get_fan_rpm",  # may not exist on all firmware
}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _safe(callable_: Callable[[], Any], default: Any = None) -> Any:
    try:
        return callable_()
    except Exception:
        return default


class ServerMonitorService:
    """Collect host metrics without delaying DNS/health loops."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        top_process_limit: int = 15,
        include_temps: bool = True,
        include_pi_hardware: bool = True,
        include_smart: bool = False,
        cpu_sample_window: int = 12,
        command_timeout: float = 2.0,
        public_ip_provider: Optional[Callable[[], Optional[str]]] = None,
    ) -> None:
        self.enabled = enabled
        self.top_process_limit = top_process_limit
        self.include_temps = include_temps
        self.include_pi_hardware = include_pi_hardware
        self.include_smart = include_smart
        self.command_timeout = command_timeout
        self.public_ip_provider = public_ip_provider
        self._last_net: Optional[Any] = None
        self._last_net_ts: Optional[float] = None
        self._last_disk_io: Optional[Any] = None
        self._last_disk_io_ts: Optional[float] = None
        self._cpu_primed = False
        self._cpu_samples: Deque[dict[str, Any]] = deque(maxlen=max(2, cpu_sample_window))
        self._pending_samples: list[dict[str, Any]] = []
        self._vcgencmd = shutil.which("vcgencmd")
        self._smartctl = shutil.which("smartctl")

    # ----- public collectors -----

    def collect_fast(self) -> dict[str, Any]:
        """CPU / memory / network / temps / Pi — intended ~5s; non-blocking."""

        if not self.enabled:
            return {"available": False, "reason": "disabled"}
        if psutil is None:
            return {"available": False, "reason": "psutil_unavailable"}

        collected_at = _utc_now().isoformat()
        cpu = self._cpu()
        memory = self._memory()
        swap = self._swap()
        network = self._network_throughput()
        load = self._load()
        temperatures = self._temperatures() if self.include_temps else None
        pi = self._pi_hardware() if self.include_pi_hardware else None

        payload: dict[str, Any] = {
            "available": True,
            "collected_at": collected_at,
            "cpu": cpu,
            "memory": memory,
            "swap": swap,
            "network": network,
            "load": load,
            "temperatures": temperatures,
            "pi": pi,
            # Back-compat alias used by earlier API snapshots
            "pi_throttling": (pi or {}).get("throttling") if pi else None,
        }
        self._pending_samples.append(
            {
                "collected_at": collected_at,
                "cpu": cpu,
                "memory": memory,
                "swap": swap,
                "network": network,
                "load": load,
                "temperatures": temperatures,
                "pi": pi,
            }
        )
        return payload

    def drain_pending_samples(self) -> list[dict[str, Any]]:
        """Return and clear in-memory 5s samples for ~60s SQLite persistence."""

        samples = list(self._pending_samples)
        self._pending_samples.clear()
        return samples

    def collect_disk(self) -> dict[str, Any]:
        if not self.enabled:
            return {"available": False, "reason": "disabled"}
        if psutil is None:
            return {"available": False, "reason": "psutil_unavailable"}

        filesystems = self._filesystems()
        return {
            "available": True,
            "collected_at": _utc_now().isoformat(),
            "filesystems": filesystems,
            "disk_io": self._disk_io(),
            "smart": self._smart_status() if self.include_smart else None,
        }

    def collect_system(self) -> dict[str, Any]:
        """Server info panel: identity, OS, uptime, CPU counts."""

        boot = _safe(psutil.boot_time) if psutil else None
        uptime = None
        boot_iso = None
        if boot:
            boot_iso = datetime.fromtimestamp(boot, tz=timezone.utc).isoformat()
            uptime = max(0.0, time.time() - boot)

        info: dict[str, Any] = {
            "available": psutil is not None and self.enabled,
            "collected_at": _utc_now().isoformat(),
            "hostname": socket.gethostname(),
            "fqdn": _safe(socket.getfqdn, socket.gethostname()),
            "platform": platform.platform(),
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
            "processor": platform.processor() or None,
            "python_version": platform.python_version(),
            "boot_time": boot_iso,
            "uptime_seconds": uptime,
            "cpu_count_logical": _safe(psutil.cpu_count) if psutil else None,
            "cpu_count_physical": (
                _safe(lambda: psutil.cpu_count(logical=False)) if psutil else None
            ),
        }
        if not self.enabled:
            info["available"] = False
            info["reason"] = "disabled"
        elif psutil is None:
            info["available"] = False
            info["reason"] = "psutil_unavailable"
        return info

    def collect_network_detail(self) -> dict[str, Any]:
        """Dynamic NICs + optional public IP / DDNS meta (never secrets)."""

        base = self._network_throughput() if psutil and self.enabled else {
            "available": False
        }
        addrs: list[dict[str, Any]] = []
        if psutil and self.enabled:
            per_nic = _safe(lambda: psutil.net_if_addrs(), {}) or {}
            stats = _safe(lambda: psutil.net_if_stats(), {}) or {}
            for name, entries in per_nic.items():
                if name.startswith("lo"):
                    continue
                st = stats.get(name)
                ipv4 = [
                    e.address
                    for e in entries
                    if getattr(e, "family", None) == socket.AF_INET
                ]
                ipv6 = [
                    e.address
                    for e in entries
                    if getattr(e, "family", None) == getattr(socket, "AF_INET6", object())
                ]
                addrs.append(
                    {
                        "name": name,
                        "is_up": getattr(st, "isup", None) if st else None,
                        "speed_mbps": getattr(st, "speed", None) if st else None,
                        "mtu": getattr(st, "mtu", None) if st else None,
                        "ipv4": ipv4,
                        "ipv6": ipv6,
                    }
                )
        public_ip = None
        if self.public_ip_provider is not None:
            public_ip = _safe(self.public_ip_provider)
        return {
            "available": bool(psutil) and self.enabled,
            "collected_at": _utc_now().isoformat(),
            "throughput": base,
            "interfaces": addrs,
            "public_ip": public_ip,
        }

    def collect_top_processes(self) -> dict[str, Any]:
        """Top processes by CPU/mem. Never includes argv/env/cmdline."""

        if not self.enabled:
            return {"available": False, "reason": "disabled", "processes": []}
        if psutil is None:
            return {
                "available": False,
                "reason": "psutil_unavailable",
                "processes": [],
            }

        processes: list[dict[str, Any]] = []
        for proc in _safe(psutil.process_iter, []) or []:
            try:
                with proc.oneshot():
                    info = {
                        "pid": proc.pid,
                        "name": proc.name(),
                        "username": _safe(proc.username),
                        "status": _safe(proc.status),
                        "cpu_percent": float(proc.cpu_percent(interval=None) or 0.0),
                        "memory_percent": float(
                            _safe(proc.memory_percent, 0.0) or 0.0
                        ),
                        "memory_rss_mb": None,
                        "create_time": None,
                        "num_threads": _safe(proc.num_threads),
                    }
                    mem = _safe(proc.memory_info)
                    if mem is not None:
                        info["memory_rss_mb"] = round(mem.rss / (1024 * 1024), 2)
                    created = _safe(proc.create_time)
                    if created:
                        info["create_time"] = datetime.fromtimestamp(
                            created, tz=timezone.utc
                        ).isoformat()
                    processes.append(info)
            except (psutil.Error, PermissionError, ProcessLookupError):
                continue

        processes.sort(
            key=lambda p: (p.get("cpu_percent") or 0.0, p.get("memory_percent") or 0.0),
            reverse=True,
        )
        return {
            "available": True,
            "collected_at": _utc_now().isoformat(),
            "processes": processes[: self.top_process_limit],
        }

    def collect_overview(self) -> dict[str, Any]:
        fast = self.collect_fast()
        disk = self.collect_disk()
        system = self.collect_system()
        tops = self.collect_top_processes()
        net = self.collect_network_detail()
        return {
            "available": bool(fast.get("available")),
            "collected_at": _utc_now().isoformat(),
            "system": system,
            "cpu": fast.get("cpu"),
            "memory": fast.get("memory"),
            "swap": fast.get("swap"),
            "load": fast.get("load"),
            "network": net,
            "temperatures": fast.get("temperatures"),
            "pi": fast.get("pi"),
            "disk": disk,
            "top_processes": tops.get("processes", []),
        }

    # ----- internals -----

    def _cpu(self) -> dict[str, Any]:
        assert psutil is not None
        if not self._cpu_primed:
            _safe(lambda: psutil.cpu_percent(interval=None))
            _safe(lambda: psutil.cpu_percent(interval=None, percpu=True))
            self._cpu_primed = True

        overall = _safe(lambda: psutil.cpu_percent(interval=None))
        per_core = _safe(lambda: psutil.cpu_percent(interval=None, percpu=True), None)
        # Do not invent 0 when reading fails
        sample = {
            "ts": _utc_now().isoformat(),
            "percent": overall,
            "per_core_percent": per_core,
        }
        if overall is not None:
            self._cpu_samples.append(sample)

        freq = _safe(psutil.cpu_freq)
        recent = list(self._cpu_samples)
        numeric = [s["percent"] for s in recent if s.get("percent") is not None]
        return {
            "percent": overall,
            "per_core_percent": per_core,
            "count_logical": _safe(psutil.cpu_count),
            "count_physical": _safe(lambda: psutil.cpu_count(logical=False)),
            "freq_current_mhz": getattr(freq, "current", None) if freq else None,
            "freq_min_mhz": getattr(freq, "min", None) if freq else None,
            "freq_max_mhz": getattr(freq, "max", None) if freq else None,
            "recent_samples": recent,
            "percent_avg_window": (
                round(sum(numeric) / len(numeric), 2) if numeric else None
            ),
            "sample_count": len(recent),
        }

    def _memory(self) -> dict[str, Any]:
        assert psutil is not None
        mem = _safe(psutil.virtual_memory)
        if mem is None:
            return {"available": False}
        return {
            "total_mb": round(mem.total / (1024 * 1024), 2),
            "available_mb": round(mem.available / (1024 * 1024), 2),
            "used_mb": round(mem.used / (1024 * 1024), 2),
            "percent": mem.percent,
        }

    def _swap(self) -> dict[str, Any]:
        assert psutil is not None
        swap = _safe(psutil.swap_memory)
        if swap is None:
            return {"available": False}
        return {
            "total_mb": round(swap.total / (1024 * 1024), 2),
            "used_mb": round(swap.used / (1024 * 1024), 2),
            "percent": swap.percent,
            "sin_mb": round(getattr(swap, "sin", 0) / (1024 * 1024), 2),
            "sout_mb": round(getattr(swap, "sout", 0) / (1024 * 1024), 2),
        }

    def _load(self) -> dict[str, Any]:
        try:
            one, five, fifteen = os.getloadavg()
            return {"load_1": one, "load_5": five, "load_15": fifteen}
        except (AttributeError, OSError):
            return {"available": False}

    def _filesystems(self) -> list[dict[str, Any]]:
        assert psutil is not None
        results: list[dict[str, Any]] = []
        skip_fs = {"squashfs", "overlay", "tmpfs", "devtmpfs", "proc", "sysfs", "cgroup", "cgroup2"}
        for part in _safe(psutil.disk_partitions, []) or []:
            if (part.fstype or "").lower() in skip_fs:
                continue
            usage = _safe(lambda p=part: psutil.disk_usage(p.mountpoint))
            if usage is None:
                continue
            results.append(
                {
                    "device": part.device,
                    "mountpoint": part.mountpoint,
                    "fstype": part.fstype,
                    "total_gb": round(usage.total / (1024**3), 2),
                    "used_gb": round(usage.used / (1024**3), 2),
                    "free_gb": round(usage.free / (1024**3), 2),
                    "percent": usage.percent,
                }
            )
        return results

    def _disk_io(self) -> dict[str, Any]:
        assert psutil is not None
        counters = _safe(psutil.disk_io_counters)
        now = time.monotonic()
        if counters is None:
            return {"available": False}
        result: dict[str, Any] = {
            "read_bytes": counters.read_bytes,
            "write_bytes": counters.write_bytes,
            "read_count": counters.read_count,
            "write_count": counters.write_count,
            "read_bytes_per_sec": None,
            "write_bytes_per_sec": None,
        }
        if self._last_disk_io is not None and self._last_disk_io_ts is not None:
            dt = max(now - self._last_disk_io_ts, 1e-6)
            result["read_bytes_per_sec"] = (
                counters.read_bytes - self._last_disk_io.read_bytes
            ) / dt
            result["write_bytes_per_sec"] = (
                counters.write_bytes - self._last_disk_io.write_bytes
            ) / dt
        self._last_disk_io = counters
        self._last_disk_io_ts = now
        return result

    def _smart_status(self) -> dict[str, Any]:
        """Optional SMART health via smartctl -H (read-only). Unavailable ≠ failed."""

        if not self._smartctl:
            return {"available": False, "reason": "smartctl_not_found"}
        devices = self._block_devices()
        if not devices:
            return {"available": False, "reason": "no_block_devices"}
        reports: list[dict[str, Any]] = []
        for dev in devices[:8]:
            try:
                proc = subprocess.run(
                    [self._smartctl, "-H", "-n", "standby", dev],
                    capture_output=True,
                    text=True,
                    timeout=self.command_timeout,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                reports.append(
                    {
                        "device": dev,
                        "available": False,
                        "reason": exc.__class__.__name__,
                        "passed": None,
                    }
                )
                continue
            text = (proc.stdout or "") + (proc.stderr or "")
            passed = None
            if "PASSED" in text:
                passed = True
            elif "FAILED" in text:
                passed = False
            reports.append(
                {
                    "device": dev,
                    "available": proc.returncode in {0, 4},  # 4 = below threshold warn
                    "passed": passed,
                    "returncode": proc.returncode,
                }
            )
        return {
            "available": any(r.get("available") for r in reports),
            "devices": reports,
        }

    @staticmethod
    def _block_devices() -> list[str]:
        root = Path("/sys/block")
        if not root.exists():
            return []
        devices: list[str] = []
        for entry in sorted(root.iterdir()):
            name = entry.name
            if name.startswith(("loop", "ram", "dm-", "zram")):
                continue
            devices.append(f"/dev/{name}")
        return devices

    def _network_throughput(self) -> dict[str, Any]:
        assert psutil is not None
        counters = _safe(psutil.net_io_counters)
        now = time.monotonic()
        if counters is None:
            return {"available": False}
        result: dict[str, Any] = {
            "bytes_sent": counters.bytes_sent,
            "bytes_recv": counters.bytes_recv,
            "packets_sent": counters.packets_sent,
            "packets_recv": counters.packets_recv,
            "errin": getattr(counters, "errin", None),
            "errout": getattr(counters, "errout", None),
            "dropin": getattr(counters, "dropin", None),
            "dropout": getattr(counters, "dropout", None),
            "bytes_sent_per_sec": None,
            "bytes_recv_per_sec": None,
        }
        if self._last_net is not None and self._last_net_ts is not None:
            dt = max(now - self._last_net_ts, 1e-6)
            result["bytes_sent_per_sec"] = (
                counters.bytes_sent - self._last_net.bytes_sent
            ) / dt
            result["bytes_recv_per_sec"] = (
                counters.bytes_recv - self._last_net.bytes_recv
            ) / dt
        self._last_net = counters
        self._last_net_ts = now

        per_nic = _safe(lambda: psutil.net_io_counters(pernic=True), {})
        if not isinstance(per_nic, dict):
            per_nic = {}
        interfaces: list[dict[str, Any]] = []
        for name, nic in per_nic.items():
            if name.startswith("lo"):
                continue
            interfaces.append(
                {
                    "name": name,
                    "bytes_sent": nic.bytes_sent,
                    "bytes_recv": nic.bytes_recv,
                }
            )
        result["interfaces"] = interfaces
        return result

    def _temperatures(self) -> dict[str, Any]:
        assert psutil is not None
        sensors = _safe(psutil.sensors_temperatures, {}) or {}
        readings: list[dict[str, Any]] = []
        for chip, entries in sensors.items():
            for entry in entries:
                current = getattr(entry, "current", None)
                if current is None:
                    continue
                readings.append(
                    {
                        "chip": chip,
                        "label": entry.label or chip,
                        "current_c": current,
                        "high_c": entry.high,
                        "critical_c": entry.critical,
                    }
                )
        for item in self._read_thermal_zones():
            if item.get("current_c") is None:
                continue
            if not any(
                r.get("label") == item["label"]
                and r.get("current_c") is not None
                and abs(r["current_c"] - item["current_c"]) < 0.2
                for r in readings
            ):
                readings.append(item)
        return {"available": bool(readings), "readings": readings}

    def _read_thermal_zones(self) -> list[dict[str, Any]]:
        root = Path("/sys/class/thermal")
        if not root.exists():
            return []
        readings: list[dict[str, Any]] = []
        for zone in sorted(root.glob("thermal_zone*")):
            try:
                temp_raw = (zone / "temp").read_text().strip()
                temp_c = float(temp_raw) / 1000.0
                label = "thermal"
                type_path = zone / "type"
                if type_path.exists():
                    label = type_path.read_text().strip() or label
                readings.append(
                    {
                        "chip": zone.name,
                        "label": label,
                        "current_c": temp_c,
                        "high_c": None,
                        "critical_c": None,
                    }
                )
            except (OSError, ValueError):
                continue
        return readings

    def _pi_hardware(self) -> dict[str, Any]:
        """Pi temp/throttle/undervoltage/freq/fan. Missing sensors → null, not 0."""

        throttling = self._pi_throttling()
        temp_c = self._vc_measure_temp()
        arm_hz = self._vc_measure_clock("arm")
        core_hz = self._vc_measure_clock("core")
        fan_rpm = self._vc_fan_rpm()
        available = bool(
            throttling.get("available")
            or temp_c is not None
            or arm_hz is not None
            or core_hz is not None
            or fan_rpm is not None
        )
        return {
            "available": available,
            "reason": None if available else "not_a_pi_or_unavailable",
            "temperature_c": temp_c,
            "arm_frequency_hz": arm_hz,
            "core_frequency_hz": core_hz,
            "fan_rpm": fan_rpm,
            "throttling": throttling if throttling.get("available") else None,
            "vcgencmd_present": bool(self._vcgencmd),
        }

    def _pi_throttling(self) -> dict[str, Any]:
        raw = None
        flags_path = Path("/sys/devices/platform/soc/soc:firmware/get_throttled")
        if flags_path.exists():
            try:
                raw = int(flags_path.read_text().strip(), 0)
            except (OSError, ValueError):
                raw = None
        if raw is None:
            out = self._vcgencmd_run("get_throttled")
            if out and "throttled=" in out:
                try:
                    raw = int(out.strip().split("=", 1)[1], 0)
                except ValueError:
                    raw = None
        if raw is None:
            return {"available": False, "reason": "not_a_pi_or_unavailable"}
        return {
            "available": True,
            "raw": raw,
            "undervoltage_now": bool(raw & 0x1),
            "freq_capped_now": bool(raw & 0x2),
            "throttled_now": bool(raw & 0x4),
            "soft_temp_limit_now": bool(raw & 0x8),
            "undervoltage_occurred": bool(raw & 0x10000),
            "freq_capped_occurred": bool(raw & 0x20000),
            "throttled_occurred": bool(raw & 0x40000),
            "soft_temp_limit_occurred": bool(raw & 0x80000),
        }

    def _vc_measure_temp(self) -> Optional[float]:
        out = self._vcgencmd_run("measure_temp")
        if not out:
            return None
        match = re.search(r"temp=([0-9.]+)", out)
        if not match:
            return None
        try:
            return float(match.group(1))
        except ValueError:
            return None

    def _vc_measure_clock(self, which: str) -> Optional[int]:
        out = self._vcgencmd_run(f"measure_clock {which}")
        if not out or "frequency" not in out:
            return None
        try:
            return int(out.strip().split("=")[-1])
        except ValueError:
            return None

    def _vc_fan_rpm(self) -> Optional[int]:
        out = self._vcgencmd_run("get_fan_rpm")
        if not out:
            return None
        match = re.search(r"([0-9]+)", out)
        if not match:
            return None
        try:
            return int(match.group(1))
        except ValueError:
            return None

    def _vcgencmd_run(self, args: str) -> Optional[str]:
        if not self._vcgencmd:
            return None
        if args not in _VC_ALLOWED or not _SAFE_VCGENCMD.match(args):
            logger.warning("Blocked non-allowlisted vcgencmd: %s", args)
            return None
        try:
            proc = subprocess.run(
                [self._vcgencmd, *args.split()],
                capture_output=True,
                text=True,
                timeout=self.command_timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if proc.returncode != 0:
            return None
        return (proc.stdout or "").strip() or None
