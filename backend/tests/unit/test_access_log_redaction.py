"""Access-log credential redaction (STEP 7.2).

Uvicorn's access logger records the full request target. The GitHub OAuth callback
carries single-use credentials (``code`` / ``state``) in its query string; the
redaction filter installed on ``uvicorn.access`` must strip those values while
preserving the rest of the request target.
"""

from __future__ import annotations

import logging

import app.main  # noqa: F401  (import installs the access-log redaction filter)

_CALLBACK_PATH = (
    "/api/v1/github/installations/callback"
    "?installation_id=781001&state=SUPER-SECRET-STATE&code=SUPER-SECRET-CODE"
)


def _access_record(args: object) -> logging.LogRecord:
    return logging.LogRecord(
        name="uvicorn.access",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg='%s - "%s %s HTTP/%s" %d',
        args=args,
        exc_info=None,
    )


def _apply_filter(record: logging.LogRecord) -> logging.LogRecord:
    logger = logging.getLogger("uvicorn.access")
    assert logger.filters, "the redaction filter must be installed on uvicorn.access"
    for log_filter in logger.filters:
        assert log_filter.filter(record) is True
    return record


def test_callback_query_credentials_are_redacted() -> None:
    record = _apply_filter(_access_record(("127.0.0.1:5000", "GET", _CALLBACK_PATH, "1.1", 303)))
    message = record.getMessage()
    assert "SUPER-SECRET-STATE" not in message
    assert "SUPER-SECRET-CODE" not in message
    assert "installation_id=781001" in message
    assert "REDACTED" in message


def test_color_formatter_dict_args_are_redacted() -> None:
    record = _apply_filter(
        _access_record(
            {
                "client_addr": "127.0.0.1:5000",
                "method": "GET",
                "full_path": _CALLBACK_PATH,
                "http_version": "1.1",
                "status_code": 303,
            }
        )
    )
    args = record.args
    assert isinstance(args, dict)
    assert "SUPER-SECRET-STATE" not in args["full_path"]
    assert "SUPER-SECRET-CODE" not in args["full_path"]
    assert "installation_id=781001" in args["full_path"]


def test_non_sensitive_query_is_preserved() -> None:
    path = "/api/v1/agents?page=2&per_page=50"
    record = _apply_filter(_access_record(("127.0.0.1:5000", "GET", path, "1.1", 200)))
    assert isinstance(record.args, tuple)
    assert record.args[2] == path


def test_path_without_query_is_unchanged() -> None:
    record = _apply_filter(_access_record(("127.0.0.1:5000", "GET", "/health", "1.1", 200)))
    assert isinstance(record.args, tuple)
    assert record.args[2] == "/health"
