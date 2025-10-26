"""Persistence helpers for storing beautifier results locally."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, Optional

from .gpt_beautifier import BeautifierResult


@dataclass
class RecordedResult:
    timestamp: str
    function_address: str
    function_name: str
    dry_run: bool
    applied: bool
    prompt: str
    payload: Dict[str, Any]

    def to_json(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False)


class ResultRecorder:
    """Append-only recorder for beautifier results."""

    def __init__(self, path: Path) -> None:
        self._path = Path(path)
        if not self._path.parent.exists():
            self._path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, function, result: BeautifierResult, *, dry_run: bool, applied: bool) -> None:
        entry_point = function.getEntryPoint()
        address = f"0x{int(entry_point.getOffset()):X}"
        record = RecordedResult(
            timestamp=datetime.now(timezone.utc).isoformat(),
            function_address=address,
            function_name=function.getName(),
            dry_run=dry_run,
            applied=applied,
            prompt=result.prompt,
            payload=result.to_dict(),
        )
        with self._path.open("a", encoding="utf-8") as handle:
            handle.write(record.to_json())
            handle.write(os.linesep)

    def iter_records(self) -> Iterator[RecordedResult]:
        if not self._path.exists():
            return iter(())
        with self._path.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                data = json.loads(line)
                yield RecordedResult(**data)
