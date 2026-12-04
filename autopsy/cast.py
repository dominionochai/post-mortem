from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import TextIO

CastRecord = tuple[float, str]


@dataclass
class RecordingStream:
    """Wraps a text stream and records every write with its timing.

    The output is an asciinema v2 cast file: `asciinema play demo.cast`
    replays the investigation at the exact pace it was performed.
    """

    sink: TextIO
    width: int = 104
    height: int = 40
    title: str = "Autopsy — digital forensics for AI agents"
    _records: list[CastRecord] = field(default_factory=list, repr=False)
    _started: float = field(default_factory=time.monotonic, repr=False)

    def write(self, text: str) -> int:
        self._records.append((round(time.monotonic() - self._started, 6), text))
        return self.sink.write(text)

    def flush(self) -> None:
        self.sink.flush()

    def save(self, path: Path) -> Path:
        header = {
            "version": 2,
            "width": self.width,
            "height": self.height,
            "timestamp": int(datetime.now(timezone.utc).timestamp()),
            "env": {
                "SHELL": os.environ.get("SHELL", ""),
                "TERM": "xterm-256color",
            },
            "title": self.title,
        }
        lines = [json.dumps(header)]
        lines.extend(
            json.dumps([elapsed, "o", text]) for elapsed, text in self._records
        )
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path
