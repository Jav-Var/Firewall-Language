"""Conjuntos de enteros representados como intervalos canónicos."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass

Range = tuple[int, int]


def _canonicalize(ranges: Iterable[Range]) -> tuple[Range, ...]:
    """Ordena, fusiona y elimina adyacencias de una lista de intervalos."""
    ordered = sorted((low, high) for low, high in ranges)
    result: list[Range] = []
    for low, high in ordered:
        if result and low <= result[-1][1] + 1:
            previous_low, previous_high = result[-1]
            result[-1] = (previous_low, max(previous_high, high))
        else:
            result.append((low, high))
    return tuple(result)


@dataclass(frozen=True)
class IntervalSet:
    ranges: tuple[Range, ...] = ()

    def __post_init__(self) -> None:
        for low, high in self.ranges:
            if low > high:
                raise ValueError("interval lower bound is greater than upper bound")
        object.__setattr__(self, "ranges", _canonicalize(self.ranges))

    @classmethod
    def from_ranges(cls, ranges: Iterable[Range]) -> IntervalSet:
        """Construye un conjunto a partir de intervalos cerrados."""
        return cls(tuple(ranges))

    @classmethod
    def full(cls, bits: int) -> IntervalSet:
        """Devuelve todos los valores representables con `bits` bits."""
        return cls.from_ranges([(0, (1 << bits) - 1)])

    def union(self, other: IntervalSet) -> IntervalSet:
        """Devuelve la unión de ambos conjuntos."""
        return self.from_ranges((*self.ranges, *other.ranges))

    def intersect(self, other: IntervalSet) -> IntervalSet:
        """Devuelve la intersección de ambos conjuntos."""
        result: list[Range] = []
        left_index = 0
        right_index = 0
        while left_index < len(self.ranges) and right_index < len(other.ranges):
            left_low, left_high = self.ranges[left_index]
            right_low, right_high = other.ranges[right_index]
            low = max(left_low, right_low)
            high = min(left_high, right_high)
            if low <= high:
                result.append((low, high))
            if left_high < right_high:
                left_index += 1
            else:
                right_index += 1
        return self.from_ranges(result)

    def complement(self, bits: int) -> IntervalSet:
        """Devuelve los valores de `bits` bits que no pertenecen al conjunto."""
        limit = (1 << bits) - 1
        result: list[Range] = []
        cursor = 0
        for low, high in self.ranges:
            if cursor < low:
                result.append((cursor, min(low - 1, limit)))
            cursor = max(cursor, high + 1)
            if cursor > limit:
                break
        if cursor <= limit:
            result.append((cursor, limit))
        return self.from_ranges(result)

    def contains(self, value: int) -> bool:
        """Indica si un valor pertenece a algún intervalo."""
        return any(low <= value <= high for low, high in self.ranges)

    def is_empty(self) -> bool:
        """Indica si el conjunto no tiene valores."""
        return not self.ranges

    def __or__(self, other: IntervalSet) -> IntervalSet:
        return self.union(other)

    def __and__(self, other: IntervalSet) -> IntervalSet:
        return self.intersect(other)

    def __iter__(self) -> Iterator[Range]:
        return iter(self.ranges)

    def __len__(self) -> int:
        return len(self.ranges)

    def __bool__(self) -> bool:
        return bool(self.ranges)
