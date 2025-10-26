"""Replay previously recorded beautifier results."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

from .apply_labels import apply_beautifier_result
from .bridge_setup import BridgeManager
from .gpt_beautifier import BeautifierResult
from .result_store import ResultRecorder


LOG = logging.getLogger(__name__)


def run_replay_mode(bridge_manager: BridgeManager, args) -> None:
    """Reapply recorded beautifier results from the given JSONL file."""

    log_path = Path(args.replay).expanduser().resolve()
    recorder = ResultRecorder(log_path)

    records = list(recorder.iter_records())
    if not records:
        LOG.warning("No records found in %s.", log_path)
        return

    processed = 0
    applied = 0

    program = bridge_manager.ensure_program()
    function_manager = program.getFunctionManager()

    for record in records:
        processed += 1
        entry_offset = int(record.function_address, 16)
        address_factory = program.getAddressFactory()
        entry_point = address_factory.getDefaultAddressSpace().getAddress(entry_offset)
        function = function_manager.getFunctionAt(entry_point)

        if function is None:
            LOG.warning("Skipping %s (%s): function not found.", record.function_name, record.function_address)
            continue

        result = BeautifierResult.from_dict(record.payload, prompt=record.prompt)
        try:
            apply_beautifier_result(function, result, bridge_manager)
            applied += 1
            LOG.info(
                "Reapplied beautifier result to %s (%s).",
                function.getName(),
                record.function_address,
            )
        except Exception:  # pragma: no cover - remote Java exceptions
            LOG.exception(
                "Failed to reapply beautifier result to %s (%s).",
                record.function_name,
                record.function_address,
            )

    LOG.info("Replay complete: processed %d record(s), applied %d.", processed, applied)
