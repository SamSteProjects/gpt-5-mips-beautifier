"""Entry point for the GPT-5 MIPS beautifier controller."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path
from typing import Optional

from .apply_labels import apply_beautifier_result
from .bridge_setup import BridgeConfig, BridgeManager
from .decompiler_utils import DecompilerFacade, iter_functions
from .gpt_beautifier import BeautifierError, GptBeautifierClient
from .result_store import ResultRecorder
from .replay import run_replay_mode


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Beautify Ghidra-decompiled MIPS functions using GPT-5.",
    )
    parser.add_argument("--start", help="Address (hex) of the first function to process.", default=None)
    parser.add_argument("--limit", type=int, help="Maximum number of functions to process.", default=None)
    parser.add_argument("--model", default="gpt-5", help="OpenAI model identifier to use.")
    parser.add_argument(
        "--temperature",
        type=float,
        default=None,
        help="Sampling temperature for GPT (omit for model default).",
    )
    parser.add_argument("--max-retries", type=int, default=3, help="Maximum retries for schema compliance.")
    parser.add_argument("--host", default="localhost", help="ghidra_bridge host.")
    parser.add_argument("--port", type=int, default=18001, help="ghidra_bridge port.")
    parser.add_argument("--dry-run", action="store_true", help="Run without applying changes to Ghidra.")
    parser.add_argument("--verbose", action="store_true", help="Enable verbose logging.")
    parser.add_argument(
        "--results-log",
        help="Path to a JSONL file where each GPT response will be recorded.",
        default=None,
    )
    parser.add_argument(
        "--replay",
        help="Replay previously recorded results from a JSONL file (no GPT calls).",
        default=None,
    )
    parser.add_argument(
        "--include-xrefs",
        action="store_true",
        help="Also beautify direct callers (cross-references) of each target function.",
    )
    parser.add_argument(
        "--xref-limit",
        type=int,
        default=None,
        help="Cap the number of cross-references processed per function (default: all).",
    )
    return parser.parse_args(argv)


def configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )


def process_functions(args: argparse.Namespace) -> None:
    bridge_manager = BridgeManager(BridgeConfig(host=args.host, port=args.port))
    bridge_manager.connect()
    bridge_manager.ensure_program()

    if args.replay and args.results_log:
        raise ValueError("Use either --replay or --results-log, not both.")

    if args.replay:
        run_replay_mode(bridge_manager, args)
        return

    client = GptBeautifierClient(
        model=args.model,
        temperature=args.temperature,
        max_retries=args.max_retries,
    )

    recorder: Optional[ResultRecorder] = None
    if args.results_log:
        recorder = ResultRecorder(Path(args.results_log))

    total = 0
    applied = 0
    processed_offsets: set[int] = set()
    roots_processed = 0

    if args.include_xrefs:
        from .xref_utils import get_calling_functions  # local import to avoid circular dependency
    else:
        get_calling_functions = None
    xref_limit = args.xref_limit if args.xref_limit and args.xref_limit > 0 else None

    with DecompilerFacade(bridge_manager) as decompiler:
        for function in iter_functions(bridge_manager, start=args.start, limit=args.limit):
            entry_offset = int(function.getEntryPoint().getOffset())
            if entry_offset in processed_offsets:
                continue

            group = [function]
            if args.include_xrefs and get_calling_functions is not None:
                callers = get_calling_functions(bridge_manager, function, max_callers=xref_limit)
                group.extend(callers)

            for current in group:
                current_offset = int(current.getEntryPoint().getOffset())
                if current_offset in processed_offsets:
                    continue

                total += 1
                logging.info("Processing function %s @ %s", current.getName(), current.getEntryPoint())
                c_code = decompiler.decompile(current)
                if not c_code:
                    logging.warning("Skipping %s due to failed decompilation.", current.getName())
                    processed_offsets.add(current_offset)
                    continue
                try:
                    result = client.request(c_code)
                except BeautifierError as exc:
                    logging.error("Beautifier failed for %s: %s", current.getName(), exc)
                    processed_offsets.add(current_offset)
                    continue

                if args.dry_run:
                    logging.info(
                        "DRY-RUN result for %s: function=%s comment=%r variables=%s",
                        current.getName(),
                        result.new_function_name,
                        result.summary_comment,
                        result.variables,
                    )
                    if recorder:
                        recorder.record(current, result, dry_run=True, applied=False)
                    processed_offsets.add(current_offset)
                    continue

                applied_successfully = False
                try:
                    apply_beautifier_result(current, result, bridge_manager)
                    applied_successfully = True
                finally:
                    if recorder:
                        recorder.record(current, result, dry_run=False, applied=applied_successfully)

                if applied_successfully:
                    applied += 1

                processed_offsets.add(current_offset)

            roots_processed += 1
            if args.limit is not None and roots_processed >= args.limit:
                break

    logging.info("Processed %d function(s); applied beautifications to %d.", total, applied)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    configure_logging(args.verbose)
    try:
        process_functions(args)
    except Exception as exc:  # pragma: no cover - runtime errors bubble to CLI
        logging.exception("Fatal error while running GPT beautifier: %s", exc)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
