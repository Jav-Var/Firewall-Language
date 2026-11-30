from fwl.diagnostics import (
    Diagnostic,
    Severity,
    Span,
    has_errors,
    promote_warnings,
    render_diagnostics,
)


def test_render_diagnostics_includes_caret() -> None:
    diagnostic = Diagnostic(
        code="E003",
        severity=Severity.ERROR,
        message="incompatible port set",
        span=Span(2, 6),
    )
    rendered = render_diagnostics((diagnostic,), "first\n  from 80;\n", "test.fwl")
    assert "test.fwl:2:6: error E003: incompatible port set" in rendered
    assert "      ^" in rendered


def test_promote_warnings() -> None:
    warning = Diagnostic("W001", Severity.WARNING, "shadowed", Span(1, 1))
    promoted = promote_warnings((warning,))
    assert promoted[0].severity is Severity.ERROR
    assert has_errors(promoted)
