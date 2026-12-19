from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence

from src.schemas import ScriptTurn


class ModelProvider(ABC):
    """Minimal interface so ScriptedModel can be swapped for a real LLM later."""

    @abstractmethod
    def next_turn(self) -> ScriptTurn | None:
        """Return the next turn to execute, or None when the run should finish."""

    def observe(self, tool_name: str, result: str) -> None:
        """Hook for real LLMs to append tool results to conversation history."""


class ScriptedModel(ModelProvider):
    """Deterministic model that replays turns from task.json in order."""

    def __init__(self, script: Sequence[ScriptTurn]) -> None:
        self._script = list(script)
        self._index = 0

    def next_turn(self) -> ScriptTurn | None:
        if self._index >= len(self._script):
            return None
        turn = self._script[self._index]
        self._index += 1
        return turn