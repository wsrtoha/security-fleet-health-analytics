"""Command line: read one telemetry document from stdin, write one JSON report to stdout.

Exit codes: 0 valid report (whatever the health), 1 internal error, 2 invalid input, 3 output limit.
The command takes no arguments. Any argument prints a usage line to stderr and exits with 64.

A failure while reading stdin or analyzing gives the constant INTERNAL_ERROR envelope (exit 1). That
includes a process started without a usable stdin. A failure while writing stdout cannot be reported
on stdout: the command then returns 1 and writes nothing to stderr, so a reader may see no output or
a truncated document. That covers a process started without stdout and a pipe whose reader has gone.

Streams passed to main need read(n) returning bytes up to end of input, and write(data) returning
the number of bytes taken, plus flush(). A read that returns anything but bytes is an internal error.

The default stdout is the unbuffered stream under sys.stdout. A failed write leaves nothing in a
Python buffer, so the interpreter has nothing to flush at exit and prints no diagnostic of its own.
"""
import sys

from .report import EXIT, analyze, dumps, envelope
from .strictjson import MAX_BYTES

USAGE = b"usage: python3 -m fleethealth < telemetry.json\n"


def _binary(stream, unbuffered=False):
    """Binary layer of a standard stream, or None when the process has no such stream."""
    layer = getattr(stream, "buffer", None)
    return getattr(layer, "raw", layer) if unbuffered else layer


def _write_all(stream, data):
    """Write every byte. An unbuffered stream may take only part of the data per call.

    Each call must report a count from 1 to the number of bytes offered. Zero, a negative or too
    large number, None and a non-integer all fail at once. The call is never retried, so a stream
    that makes no progress cannot keep the loop running.
    """
    view = memoryview(data)
    while view:
        written = stream.write(view)
        if type(written) is not int or not 0 < written <= len(view):
            raise OSError("invalid write count")
        view = view[written:]
    stream.flush()


def main(argv=None, stdin=None, stdout=None, stderr=None, analyzer=analyze):
    argv = sys.argv[1:] if argv is None else argv
    stdin = _binary(sys.stdin) if stdin is None else stdin
    stdout = _binary(sys.stdout, unbuffered=True) if stdout is None else stdout
    stderr = _binary(sys.stderr) if stderr is None else stderr
    if argv:
        try:
            _write_all(stderr, USAGE)
        except Exception:  # no usable stderr: the exit code still says what happened
            pass
        return 64
    try:
        data = stdin.read(MAX_BYTES + 1)  # never read past the limit
        if type(data) is not bytes:  # no data available or a text stream: a transport fault
            raise OSError("invalid read result")
        code, out = analyzer(data)
    except Exception:  # constant envelope only: no traceback, no input text
        code, out = EXIT["INTERNAL_ERROR"], dumps(envelope("INTERNAL_ERROR"))
    try:
        _write_all(stdout, out)
    except Exception:  # the output channel itself failed; there is nowhere left to report it
        return EXIT["INTERNAL_ERROR"]
    return code
