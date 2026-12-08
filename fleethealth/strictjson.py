"""Bounded, iterative JSON parser for telemetry input.

The parser accepts objects, arrays, strings, integers, true, false and null. It never recurses, so
deep nesting cannot exhaust the interpreter stack. The byte limit is checked before decoding, and
container depth is checked before a container opens. Every error carries a constant code and never
any part of the input.

Two kinds of number are kept as markers instead of values. A fraction or exponent becomes FLOAT, and
an integer longer than MAX_DIGITS becomes BIG. The validator then reports INVALID_TYPE or
INTEGER_RANGE with a structural path, because only the validator knows which field was expected.
"""

MAX_BYTES = 1048576
MAX_DEPTH = 8
MAX_DIGITS = 24

_WS = " \t\r\n"
_ESC = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
_BOM = b"\xef\xbb\xbf"


class ParseError(Exception):
    """Raised with a constant code; the message never contains input text."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class _Marker:
    __slots__ = ("name",)

    def __init__(self, name):
        self.name = name

    def __repr__(self):
        return self.name


FLOAT = _Marker("FLOAT")
BIG = _Marker("BIG")


def parse(data):
    """Parse bytes into Python values. Raises ParseError on any violation."""
    if not isinstance(data, (bytes, bytearray)):
        raise ParseError("INVALID_JSON")
    if len(data) > MAX_BYTES:
        raise ParseError("INPUT_TOO_LARGE")
    if bytes(data[:3]) == _BOM:
        raise ParseError("BOM_NOT_ALLOWED")
    try:
        text = bytes(data).decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise ParseError("INVALID_UTF8") from None
    return _Parser(text).run()


class _Parser:
    def __init__(self, text):
        self.s = text
        self.i = 0
        self.n = len(text)

    def _ws(self):
        s, i, n = self.s, self.i, self.n
        while i < n and s[i] in _WS:
            i += 1
        self.i = i

    def run(self):
        # Each open container is [value, pending_key, is_object, has_member].
        stack = []
        while True:
            self._ws()
            if self.i >= self.n:
                raise ParseError("INVALID_JSON")
            c = self.s[self.i]
            top = stack[-1] if stack else None
            if top is not None and top[2] and top[1] is None:
                if c == "}" and not top[3]:
                    self.i += 1
                    value = stack.pop()[0]
                    done, value = self._attach(stack, value)
                    if done:
                        return self._finish(value)
                    continue
                if c != '"':
                    raise ParseError("INVALID_JSON")
                key = self._string()
                if key in top[0]:
                    raise ParseError("DUPLICATE_KEY")
                self._ws()
                if self.i >= self.n or self.s[self.i] != ":":
                    raise ParseError("INVALID_JSON")
                self.i += 1
                top[1] = key
                continue
            if top is not None and not top[2] and not top[3] and c == "]":
                self.i += 1
                value = stack.pop()[0]
                done, value = self._attach(stack, value)
                if done:
                    return self._finish(value)
                continue
            if c == "{" or c == "[":
                if len(stack) + 1 > MAX_DEPTH:
                    raise ParseError("DEPTH_LIMIT")
                self.i += 1
                stack.append([{} if c == "{" else [], None, c == "{", False])
                continue
            done, value = self._attach(stack, self._scalar())
            if done:
                return self._finish(value)

    def _finish(self, value):
        self._ws()
        if self.i != self.n:
            raise ParseError("INVALID_JSON")
        return value

    def _attach(self, stack, value):
        """Attach a finished value to its parent. Returns (document_complete, value)."""
        while True:
            if not stack:
                return True, value
            top = stack[-1]
            if top[2]:
                top[0][top[1]] = value
                top[1] = None
            else:
                top[0].append(value)
            top[3] = True
            self._ws()
            if self.i >= self.n:
                raise ParseError("INVALID_JSON")
            c = self.s[self.i]
            if c == ",":
                self.i += 1
                top[3] = False
                self._ws()
                if self.i < self.n and self.s[self.i] in "}]":
                    raise ParseError("INVALID_JSON")
                return False, None
            if c == ("}" if top[2] else "]"):
                self.i += 1
                value = stack.pop()[0]
                continue
            raise ParseError("INVALID_JSON")

    def _scalar(self):
        s, i = self.s, self.i
        c = s[i]
        if c == '"':
            return self._string()
        for word, value in (("true", True), ("false", False), ("null", None)):
            if s.startswith(word, i):
                self.i = i + len(word)
                return value
        for word in ("NaN", "Infinity", "-Infinity"):
            if s.startswith(word, i):
                raise ParseError("NONFINITE_NUMBER")
        if c == "-" or "0" <= c <= "9":
            return self._number()
        raise ParseError("INVALID_JSON")

    def _number(self):
        s, i, n = self.s, self.i, self.n
        neg = s[i] == "-"
        if neg:
            i += 1
        start = i
        while i < n and "0" <= s[i] <= "9":
            i += 1
        digits = s[start:i]
        if not digits or (len(digits) > 1 and digits[0] == "0"):
            raise ParseError("INVALID_JSON")
        marker = None
        if i < n and s[i] == ".":
            i += 1
            f0 = i
            while i < n and "0" <= s[i] <= "9":
                i += 1
            if i == f0:
                raise ParseError("INVALID_JSON")
            marker = FLOAT
        if i < n and s[i] in "eE":
            i += 1
            if i < n and s[i] in "+-":
                i += 1
            e0 = i
            while i < n and "0" <= s[i] <= "9":
                i += 1
            if i == e0:
                raise ParseError("INVALID_JSON")
            marker = FLOAT
        self.i = i
        if marker is not None:
            return marker
        if len(digits) > MAX_DIGITS:
            return BIG
        value = int(digits)
        return -value if neg else value

    def _string(self):
        s, n = self.s, self.n
        i = self.i + 1
        out = []
        while True:
            if i >= n:
                raise ParseError("INVALID_JSON")
            c = s[i]
            if c == '"':
                i += 1
                break
            if c == "\\":
                if i + 1 >= n:
                    raise ParseError("INVALID_JSON")
                e = s[i + 1]
                if e in _ESC:
                    out.append(_ESC[e])
                    i += 2
                elif e == "u":
                    h = s[i + 2:i + 6]
                    if len(h) != 4 or any(ch not in "0123456789abcdefABCDEF" for ch in h):
                        raise ParseError("INVALID_JSON")
                    # Lone surrogates are kept as code points; the validator rejects them as tokens.
                    out.append(chr(int(h, 16)))
                    i += 6
                else:
                    raise ParseError("INVALID_JSON")
            else:
                if ord(c) < 0x20:
                    raise ParseError("INVALID_JSON")
                out.append(c)
                i += 1
        self.i = i
        return "".join(out)
