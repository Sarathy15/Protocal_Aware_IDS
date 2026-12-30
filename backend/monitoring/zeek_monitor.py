"""Zeek live monitoring controller.

Supports native Linux execution, WSL2 execution from Windows, and passive
monitoring of an existing JSON conn.log file (e.g., from Zeek live capture or
offline PCAP replay). Never claims Zeek is running if the binary is missing or
the subprocess fails.
"""

from __future__ import annotations

import logging
import shutil
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from backend.config import PROJECT_ROOT, Settings

logger = logging.getLogger(__name__)


@dataclass
class SensorStatus:
    """Runtime status snapshot for a monitoring sensor."""

    name: str
    enabled: bool
    available: bool
    running: bool
    mode: str  # "native", "wsl", "log_tail_only", "unavailable"
    interface: str
    log_path: str
    log_exists: bool
    pid: Optional[int] = None
    last_started_at: Optional[str] = None
    last_error: Optional[str] = None
    binary_path: Optional[str] = None


def _windows_to_wsl_path(win_path: Path) -> str:
    """Convert a Windows path (C:\\foo\\bar) to WSL mount path (/mnt/c/foo/bar)."""
    resolved = win_path.resolve()
    drive = resolved.drive.rstrip(":").lower()
    if not drive:
        return resolved.as_posix()
    rest = str(resolved).split(":", 1)[1].replace("\\", "/")
    return f"/mnt/{drive}{rest}"


class ZeekMonitor:
    """Manages Zeek process lifecycle and JSON conn.log availability."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.log_path: Path = settings.resolve_path(settings.zeek_conn_log_path)
        self.config_script: Path = (
            PROJECT_ROOT / "backend" / "config_files" / "zeek_local.zeek"
        )
        self._process: Optional[subprocess.Popen[str]] = None
        self._last_started_at: Optional[str] = None
        self._last_error: Optional[str] = None

    def _detect_binary(self) -> tuple[bool, str, Optional[str]]:
        """Check whether Zeek binary is reachable natively or via WSL2."""
        if self.settings.use_wsl_for_sensors:
            wsl = shutil.which("wsl")
            if not wsl:
                return False, "unavailable", None
            try:
                proc = subprocess.run(
                    [
                        wsl,
                        "-d",
                        self.settings.wsl_distro,
                        "--",
                        "bash",
                        "-lc",
                        "command -v zeek || [ -x /opt/zeek/bin/zeek ] && echo /opt/zeek/bin/zeek",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                out = proc.stdout.strip().splitlines()
                if proc.returncode == 0 and out:
                    return True, "wsl", out[0].strip()
            except (subprocess.SubprocessError, OSError) as exc:
                logger.warning("WSL Zeek probe failed: %s", exc)
            return False, "unavailable", None

        found = shutil.which(self.settings.zeek_binary_path)
        if found:
            return True, "native", found
        p = Path(self.settings.zeek_binary_path)
        if p.is_file():
            return True, "native", str(p)
        return False, "log_tail_only" if self.log_path.is_file() else "unavailable", None

    @property
    def is_process_running(self) -> bool:
        return self._process is not None and self._process.poll() is None

    def start(self, interface: Optional[str] = None) -> SensorStatus:
        """Start Zeek live capture on an authorized interface if available."""
        if not self.settings.zeek_enabled:
            self._last_error = "Zeek is disabled in configuration."
            return self.status()

        if self.is_process_running:
            return self.status()

        iface = (interface or self.settings.network_interface or "").strip()
        available, mode, binary = self._detect_binary()
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

        if not available or not binary:
            self._last_error = (
                "Zeek binary not installed. Falling back to passive log tailing "
                f"at {self.log_path}."
            )
            logger.info(self._last_error)
            return self.status()

        if not iface:
            self._last_error = (
                "No authorized NETWORK_INTERFACE configured; passive log tailing active."
            )
            return self.status()

        try:
            if mode == "wsl":
                wsl_log_dir = _windows_to_wsl_path(self.log_path.parent)
                wsl_script = _windows_to_wsl_path(self.config_script)
                cmd = [
                    "wsl",
                    "-d",
                    self.settings.wsl_distro,
                    "--",
                    "bash",
                    "-lc",
                    f"cd '{wsl_log_dir}' && '{binary}' -C -i '{iface}' '{wsl_script}'",
                ]
                cwd = None
            else:
                cmd = [binary, "-C", "-i", iface, str(self.config_script)]
                cwd = str(self.log_path.parent)

            self._process = subprocess.Popen(
                cmd,
                cwd=cwd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self._last_started_at = datetime.now(timezone.utc).isoformat()
            self._last_error = None
            logger.info("Started Zeek sensor (mode=%s, iface=%s, pid=%s)", mode, iface, self._process.pid)
        except (OSError, subprocess.SubprocessError) as exc:
            self._last_error = f"Failed to start Zeek: {exc}"
            self._process = None
            logger.error(self._last_error)

        return self.status()

    def stop(self) -> SensorStatus:
        """Stop Zeek subprocess cleanly if running."""
        if self._process is not None:
            try:
                if self._process.poll() is None:
                    self._process.terminate()
                    try:
                        self._process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        self._process.kill()
            except OSError as exc:
                self._last_error = f"Error stopping Zeek: {exc}"
            finally:
                self._process = None
        return self.status()

    def status(self) -> SensorStatus:
        """Return honest current status of Zeek sensor."""
        available, mode, binary = self._detect_binary()
        if self._process is not None and self._process.poll() is not None:
            stderr_out = ""
            if self._process.stderr:
                try:
                    stderr_out = self._process.stderr.read().strip()[:400]
                except OSError:
                    stderr_out = ""
            self._last_error = (
                f"Zeek exited with code {self._process.returncode}"
                + (f": {stderr_out}" if stderr_out else "")
            )
            self._process = None

        return SensorStatus(
            name="zeek",
            enabled=self.settings.zeek_enabled,
            available=available,
            running=self.is_process_running,
            mode=mode,
            interface=self.settings.network_interface,
            log_path=str(self.log_path),
            log_exists=self.log_path.is_file(),
            pid=self._process.pid if self.is_process_running and self._process else None,
            last_started_at=self._last_started_at,
            last_error=self._last_error,
            binary_path=binary,
        )

