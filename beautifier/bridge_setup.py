"""Utilities for establishing and managing a ghidra_bridge connection."""

from __future__ import annotations

import logging
from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Any, Optional

try:
    from ghidra_bridge import GhidraBridge
except ImportError as exc:  # pragma: no cover - ghidra_bridge is unavailable in CI
    raise RuntimeError(
        "ghidra_bridge is required to use the GPT beautifier controller. "
        "Install it with `pip install ghidra-bridge` before running."
    ) from exc


LOG = logging.getLogger(__name__)


@dataclass
class BridgeConfig:
    """Configuration used to establish a ghidra_bridge connection."""

    host: str = "localhost"
    port: int = 18001
    hook_import: bool = False
    namespace: Optional[dict[str, Any]] = None
    response_timeout: Optional[float] = None
    attempt_reconnect: bool = True


class BridgeManager(AbstractContextManager):
    """Context manager wrapper that maintains an active ghidra_bridge connection."""

    def __init__(self, config: BridgeConfig | None = None, *, persistent: bool = True) -> None:
        self._config = config or BridgeConfig()
        self._persistent = persistent
        self._bridge: Optional[GhidraBridge] = None
        self._remote_main: Optional[Any] = None
        LOG.debug("BridgeManager initialized with config=%s persistent=%s", self._config, self._persistent)

    @property
    def bridge(self) -> GhidraBridge:
        if self._bridge is None:
            raise RuntimeError("Bridge connection has not been established. Call `connect()` first.")
        return self._bridge

    @property
    def remote_main(self) -> Any:
        if self._remote_main is None:
            self._remote_main = self.bridge.remote_import("__main__")
        return self._remote_main

    @property
    def remote(self) -> Any:
        return self.remote_main

    def connect(self) -> GhidraBridge:
        """Establish a ghidra_bridge connection if one is not already active."""
        if self._bridge is not None:
            return self._bridge

        try:
            LOG.info("Connecting to ghidra_bridge at %s:%s", self._config.host, self._config.port)
            bridge_kwargs = {
                "connect_to_host": self._config.host,
                "connect_to_port": self._config.port,
                "namespace": self._config.namespace,
                "hook_import": self._config.hook_import,
            }
            if self._config.response_timeout is not None:
                bridge_kwargs["response_timeout"] = self._config.response_timeout
            self._bridge = GhidraBridge(**bridge_kwargs)
        except Exception:  # pragma: no cover - ghidra_bridge raises Java exceptions
            LOG.exception("Failed to connect to ghidra_bridge.")
            self._bridge = None
            if self._config.attempt_reconnect:
                raise
        else:
            LOG.info("Connection to ghidra_bridge established.")
            # Prime the bridge so the flat API is available when requested later.
            try:
                self._remote_main = self._bridge.get_flat_api()
            except Exception:  # pragma: no cover
                LOG.warning("Failed to preload flat API; continuing with lazy loading.", exc_info=True)
        return self.bridge

    def ensure_program(self) -> Any:
        """Return the current Ghidra program or raise if unavailable."""
        remote = self.remote_main
        get_program = getattr(remote, "getCurrentProgram", None)
        if callable(get_program):
            program = get_program()
        else:
            program = getattr(remote, "currentProgram", None)
        if program is None:
            raise RuntimeError("No program is currently open in Ghidra.")
        return program

    def close(self) -> None:
        if self._bridge is None:
            return
        try:
            LOG.debug("Closing ghidra_bridge connection.")
            self._bridge.close()
        finally:
            self._bridge = None
            self._remote_main = None

    # Context manager protocol -------------------------------------------------
    def __enter__(self) -> GhidraBridge:
        return self.connect()

    def __exit__(self, exc_type, exc, tb) -> None:
        if not self._persistent or exc_type is not None:
            # On error always close; otherwise only close for non-persistent mode.
            self.close()
