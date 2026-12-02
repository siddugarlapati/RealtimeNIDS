"""
Production-grade Zeek conn.log tailer.
Supports incremental JSON/TSV parsing, log rotation detection, error recovery,
and non-blocking file streaming.
"""
import os
import json
import time
import logging
from pathlib import Path
from typing import Dict, Any, Optional, Generator, Tuple

logger = logging.getLogger("ai_ids.zeek_tailer")


class ZeekLogTailer:
    """Streams live connection telemetry from Zeek's conn.log with rotation resilience."""

    def __init__(self, log_path: str, poll_interval: float = 0.5):
        self.log_path = Path(log_path)
        self.poll_interval = poll_interval
        self.file_pos = 0
        self.file_inode: Optional[int] = None
        self.is_running = False

        # Health statistics
        self.lines_read = 0
        self.parse_errors = 0
        self.last_event_time: Optional[float] = None
        self.is_healthy = False

    def stream_records(self) -> Generator[Dict[str, Any], None, None]:
        """Generator that yields parsed Zeek connection records in real time."""
        self.is_running = True

        while self.is_running:
            if not self.log_path.exists():
                self.is_healthy = False
                time.sleep(self.poll_interval)
                continue

            try:
                stat = self.log_path.stat()
                current_inode = getattr(stat, "st_ino", None)

                # Check for log rotation: inode change or size truncated
                if (self.file_inode is not None and current_inode != self.file_inode) or stat.st_size < self.file_pos:
                    logger.info("Zeek log rotation detected on %s. Resetting stream position.", self.log_path)
                    self.file_pos = 0

                self.file_inode = current_inode

                with open(self.log_path, "r", encoding="utf-8", errors="replace") as f:
                    f.seek(self.file_pos)
                    lines = f.readlines()
                    self.file_pos = f.tell()

                if not lines:
                    time.sleep(self.poll_interval)
                    continue

                self.is_healthy = True
                for line in lines:
                    line_str = line.strip()
                    if not line_str or line_str.startswith("#"):
                        continue

                    parsed = self._parse_line(line_str)
                    if parsed:
                        self.lines_read += 1
                        self.last_event_time = time.time()
                        yield parsed
                    else:
                        self.parse_errors += 1

            except Exception as e:
                logger.error("Error reading Zeek log %s: %s", self.log_path, e)
                self.is_healthy = False
                time.sleep(self.poll_interval)

    def _parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        """Parses a single log line, trying JSON first, then Zeek TSV."""
        # Try JSON
        if line.startswith("{") and line.endswith("}"):
            try:
                return json.loads(line)
            except Exception:
                pass

        # Try Zeek TSV
        fields = line.split("\t")
        if len(fields) >= 15:
            try:
                return {
                    "ts": fields[0],
                    "uid": fields[1],
                    "id.orig_h": fields[2],
                    "id.orig_p": fields[3],
                    "id.resp_h": fields[4],
                    "id.resp_p": fields[5],
                    "proto": fields[6],
                    "service": fields[7],
                    "duration": fields[8],
                    "orig_bytes": fields[9],
                    "resp_bytes": fields[10],
                    "conn_state": fields[11],
                    "orig_pkts": fields[16] if len(fields) > 16 else 1,
                    "resp_pkts": fields[18] if len(fields) > 18 else 0,
                }
            except Exception:
                return None

        return None

    def stop(self):
        self.is_running = False
