"""Best-effort removal of sensitive exception diagnostics before errors escape.

Traversal is limited to 10,000 distinct objects. If the limit is reached, the
root exception is detached from its diagnostics without clearing containers
that were not fully inspected. In that case this function returns ``False``:
the escaped exception is detached, but complete scrubbing of external aliases
cannot be claimed. Arbitrary same-process Python code is outside this helper's
containment guarantees.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import traceback
import types
from typing import Any

import httpx


_MAX_DIAGNOSTIC_NODES = 10000


def _is_cancellation_signal(error: BaseException) -> bool:
    return (
        isinstance(error, asyncio.CancelledError | concurrent.futures.CancelledError)
        or not isinstance(error, Exception)
    )


def _ignore_ordinary_error(error: Exception) -> None:
    if _is_cancellation_signal(error):
        raise error


def _instance_data(value: object) -> dict[str, Any] | None:
    """Read a standard instance dictionary without invoking properties."""
    value_type = type(value)
    mro = type.__getattribute__(value_type, "__mro__")
    for cls in mro:
        try:
            namespace = type.__getattribute__(cls, "__dict__")
            descriptor = namespace.get("__dict__")
        except Exception as error:
            _ignore_ordinary_error(error)
            return None
        if descriptor is None:
            continue
        if type(descriptor) is types.GetSetDescriptorType:
            try:
                data = descriptor.__get__(value, type(value))
            except Exception as error:
                _ignore_ordinary_error(error)
                return None
            return data if type(data) is dict else None
        # A property or user supplied descriptor is never executed.
        return None
    return None


def _safe_clear_httpx(value: object) -> bool:
    """Scrub HTTPX references and report whether every operation succeeded."""
    complete = True
    if isinstance(value, httpx.Request):
        try:
            value.headers.pop("authorization", None)
        except Exception as error:
            _ignore_ordinary_error(error)
            complete = False
        try:
            if type(value.extensions) is dict:
                dict.clear(value.extensions)
        except Exception as error:
            _ignore_ordinary_error(error)
            complete = False
    elif isinstance(value, httpx.Response):
        try:
            request = value._request
        except Exception as error:
            _ignore_ordinary_error(error)
            request = None
            complete = False
        if isinstance(request, httpx.Request):
            complete = _safe_clear_httpx(request) and complete
        try:
            value._content = b""
        except Exception as error:
            _ignore_ordinary_error(error)
            complete = False
        try:
            if type(value.extensions) is dict:
                dict.clear(value.extensions)
        except Exception as error:
            _ignore_ordinary_error(error)
            complete = False
        try:
            value.headers.clear()
        except Exception as error:
            _ignore_ordinary_error(error)
            complete = False
        try:
            value._request = None
        except Exception as error:
            _ignore_ordinary_error(error)
            complete = False
        try:
            value._stream = httpx.ByteStream(b"")
        except Exception as error:
            _ignore_ordinary_error(error)
            complete = False
    return complete


def _exception_data(error: BaseException) -> tuple[tuple[Any, ...], dict[str, Any], Any, Any, Any]:
    """Read BaseException fields through their built-in descriptors."""
    descriptors = BaseException.__dict__
    args = descriptors["args"].__get__(error, type(error))
    attrs = descriptors["__dict__"].__get__(error, type(error))
    cause = descriptors["__cause__"].__get__(error, type(error))
    context = descriptors["__context__"].__get__(error, type(error))
    tb = descriptors["__traceback__"].__get__(error, type(error))
    return args, attrs, cause, context, tb


def _detach_root(error: BaseException) -> None:
    """Remove references from the escaping exception using base descriptors."""
    descriptors = BaseException.__dict__
    for name, replacement in (
        ("args", ()),
        ("__cause__", None),
        ("__context__", None),
        ("__traceback__", None),
        ("__suppress_context__", True),
    ):
        try:
            descriptors[name].__set__(error, replacement)
        except Exception as error:
            _ignore_ordinary_error(error)
            pass
    try:
        attrs = descriptors["__dict__"].__get__(error, type(error))
        if type(attrs) is dict:
            dict.clear(attrs)
    except Exception as mutation_error:
        _ignore_ordinary_error(mutation_error)
    try:
        notes_descriptor = getattr(BaseException, "__notes__", None)
        if notes_descriptor is not None:
            value = notes_descriptor.__get__(error, type(error))
            if type(value) is list:
                list.clear(value)
    except Exception as mutation_error:
        _ignore_ordinary_error(mutation_error)


def _clear_container(value: object) -> None:
    """Clear only exact built-in containers, never user overrides."""
    if type(value) is dict:
        dict.clear(value)
    elif type(value) is list:
        list.clear(value)
    elif type(value) is set:
        set.clear(value)


def discard_exception_details(error: BaseException) -> bool:
    """Scrub diagnostics and detach traceback frames in place.

    Return ``True`` only when traversal and cleanup completed. If cancellation
    or another non-ordinary ``BaseException`` occurs during sanitization, root
    references are detached first and that signal is then propagated.
    """
    pending: list[Any] = [error]
    seen: set[int] = set()
    exceptions: list[BaseException] = []
    containers: list[object] = []
    tracebacks: list[Any] = []
    complete = True
    interrupted: BaseException | None = None

    def enqueue(values: Any) -> None:
        nonlocal complete
        for child in values:
            if len(seen) + len(pending) >= _MAX_DIAGNOSTIC_NODES:
                complete = False
                return
            pending.append(child)

    try:
        while pending:
            if len(seen) >= _MAX_DIAGNOSTIC_NODES:
                complete = False
                break
            value = pending.pop()
            if id(value) in seen:
                continue
            seen.add(id(value))
            complete = _safe_clear_httpx(value) and complete

            if isinstance(value, BaseException):
                exceptions.append(value)
                args, attrs, cause, context, tb = _exception_data(value)
                if tb is not None:
                    tracebacks.append(tb)
                enqueue((cause, context))
                enqueue(args)
                try:
                    notes = BaseException.__dict__["__notes__"].__get__(value, type(value))
                except Exception as inspection_error:
                    _ignore_ordinary_error(inspection_error)
                    notes = ()
                if type(notes) in (list, tuple):
                    enqueue(notes)
                enqueue(attrs.values())
            elif type(value) is dict:
                containers.append(value)
                enqueue(dict.keys(value))
                enqueue(dict.values(value))
            elif type(value) in (list, tuple, set, frozenset):
                if type(value) in (list, set):
                    containers.append(value)
                enqueue(value)
            else:
                attrs = _instance_data(value)
                if attrs is not None:
                    enqueue(dict.values(attrs))
            if not complete:
                break
    except asyncio.CancelledError as cancellation:
        interrupted = cancellation
    except BaseException as signal:
        # KeyboardInterrupt, SystemExit, GeneratorExit, and other cancellation
        # signals are not ordinary inspection failures and must remain visible.
        if isinstance(signal, Exception) and not _is_cancellation_signal(signal):
            complete = False
        else:
            interrupted = signal
    if interrupted is None and complete:
        try:
            for container in containers:
                _clear_container(container)
            for nested in exceptions:
                _detach_root(nested)
            for tb in tracebacks:
                traceback.clear_frames(tb)
        except asyncio.CancelledError as cancellation:
            interrupted = cancellation
        except BaseException as signal:
            if isinstance(signal, Exception) and not _is_cancellation_signal(signal):
                complete = False
            else:
                interrupted = signal
        except Exception:
            complete = False

    if interrupted is not None or not complete:
        _detach_root(error)
        for tb in tracebacks:
            try:
                traceback.clear_frames(tb)
            except Exception as cleanup_error:
                _ignore_ordinary_error(cleanup_error)
                pass
        pending.clear()
        seen.clear()
        exceptions.clear()
        containers.clear()
        tracebacks.clear()
        if interrupted is not None:
            # Remove details from a cancellation object without changing its type.
            if isinstance(interrupted, BaseException):
                _detach_root(interrupted)
            # The propagated traceback includes this frame. Empty every local
            # that could otherwise keep the original graph reachable through it.
            value = None
            args = ()
            attrs = {}
            cause = context = tb = notes = None
            signal = None
            children = None
            raise interrupted from None
        return False

    pending.clear()
    exceptions.clear()
    containers.clear()
    tracebacks.clear()
    return True
