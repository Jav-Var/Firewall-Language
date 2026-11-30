from hypothesis import given
from hypothesis import strategies as st

from fwl.intervals import IntervalSet


def _as_interval_set(values: set[int]) -> IntervalSet:
    return IntervalSet.from_ranges((value, value) for value in sorted(values))


def _assert_canonical(intervals: IntervalSet) -> None:
    ranges = intervals.ranges
    for low, high in ranges:
        assert low <= high
    for current, following in zip(ranges, ranges[1:], strict=False):
        assert current[1] + 1 < following[0]


@given(
    st.sets(st.integers(min_value=0, max_value=15), max_size=8),
    st.sets(st.integers(min_value=0, max_value=15), max_size=8),
)
def test_union_matches_python_sets(left: set[int], right: set[int]) -> None:
    result = _as_interval_set(left).union(_as_interval_set(right))
    assert {value for low, high in result for value in range(low, high + 1)} == left | right
    _assert_canonical(result)


@given(
    st.sets(st.integers(min_value=0, max_value=15), max_size=8),
    st.sets(st.integers(min_value=0, max_value=15), max_size=8),
)
def test_intersection_matches_python_sets(left: set[int], right: set[int]) -> None:
    result = _as_interval_set(left).intersect(_as_interval_set(right))
    assert {value for low, high in result for value in range(low, high + 1)} == left & right
    _assert_canonical(result)


@given(st.sets(st.integers(min_value=0, max_value=15), max_size=8))
def test_complement_matches_python_sets(values: set[int]) -> None:
    result = _as_interval_set(values).complement(8)
    expected = set(range(256)) - values
    assert {value for low, high in result for value in range(low, high + 1)} == expected
    _assert_canonical(result)


@given(
    st.lists(
        st.tuples(
            st.integers(min_value=0, max_value=15),
            st.integers(min_value=0, max_value=15),
        ),
        max_size=8,
    )
)
def test_ranges_are_always_canonical(pairs: list[tuple[int, int]]) -> None:
    ranges = [(min(low, high), max(low, high)) for low, high in pairs]
    result = IntervalSet.from_ranges(ranges)
    expected = {value for low, high in ranges for value in range(low, high + 1)}
    assert {value for low, high in result for value in range(low, high + 1)} == expected
    _assert_canonical(result)


def test_full_and_contains() -> None:
    full = IntervalSet.full(16)
    assert full.contains(0)
    assert full.contains(65535)
    assert full.complement(16).is_empty()
    assert IntervalSet().is_empty()
