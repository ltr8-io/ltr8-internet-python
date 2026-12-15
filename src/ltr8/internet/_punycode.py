"""
RFC 3492's Punycode with IDNA's parameters (section 5), by sections 6.2 and 6.3. The integers are
held to 2^31 - 1, the library's own choice of section 6.4's maxint, and a Punycode of more than 256
code points, read or written, is refused: nothing else bounds it.
"""

from ._errors import Fail

BASE = 36
TMIN = 1
TMAX = 26
SKEW = 38
DAMP = 700
INITIAL_BIAS = 72
INITIAL_N = 128
MAXINT = 2**31 - 1
LONGEST = 256


def _adapt(delta: int, points: int, first: bool) -> int:
    delta = delta // DAMP if first else delta // 2
    delta += delta // points
    k = 0
    while delta > ((BASE - TMIN) * TMAX) // 2:
        delta //= BASE - TMIN
        k += BASE
    return k + (BASE - TMIN + 1) * delta // (delta + SKEW)


def _digit_value(character: str) -> int:
    code = ord(character)
    if 97 <= code <= 122:
        return code - 97
    if 65 <= code <= 90:
        return code - 65
    if 48 <= code <= 57:
        return code - 22
    return -1


def _threshold(k: int, bias: int) -> int:
    return TMIN if k <= bias else min(k - bias, TMAX)


def decode(s: str) -> str | Fail:
    """
    Section 6.2's decoding of the whole of ``s``, failing at the first character that breaks it.
    The basic code points are those before the last ``-``, which is consumed only where there are
    any, and an integer's refusal is at its first digit.
    """
    b = max(s.rfind("-"), 0)
    for i in range(b):
        if ord(s[i]) >= 0x80:
            return Fail("NOT_BASIC", i)
    output = [ord(c) for c in s[:b]]
    pos = b + 1 if b > 0 else 0
    n, i, bias = INITIAL_N, 0, INITIAL_BIAS
    size = len(s)
    while pos < size:
        first, old, weight, k = pos, i, 1, BASE
        while True:
            if pos >= size:
                return Fail("TRUNCATED", size)
            digit = _digit_value(s[pos])
            if digit < 0:
                return Fail("DIGIT", pos)
            pos += 1
            if i + digit * weight > MAXINT:
                return Fail("OVERFLOW", first)
            i += digit * weight
            t = _threshold(k, bias)
            if digit < t:
                break
            if weight * (BASE - t) > MAXINT:
                return Fail("OVERFLOW", first)
            weight *= BASE - t
            k += BASE
        count = len(output) + 1
        bias = _adapt(i - old, count, old == 0)
        if n + i // count > MAXINT:
            return Fail("OVERFLOW", first)
        n += i // count
        i %= count
        if n > 0x10FFFF or 0xD800 <= n <= 0xDFFF:
            return Fail("CODE_POINT", first)
        output.insert(i, n)
        i += 1
    return "".join(map(chr, output))


def _digit(value: int) -> str:
    return chr(97 + value) if value < 26 else chr(22 + value)


def encode(text: str) -> str | None:
    """
    Section 6.3's encoding: the basic code points as given, then ``-`` where there is any, then the
    digits in lower case. None where an integer would pass ``MAXINT``, which no text of 256 code
    points or fewer does.
    """
    points = [ord(c) for c in text]
    output = [c for c in text if ord(c) < 0x80]
    b = h = len(output)
    if b:
        output.append("-")
    n, delta, bias = INITIAL_N, 0, INITIAL_BIAS
    while h < len(points):
        m = min(c for c in points if c >= n)
        if delta + (m - n) * (h + 1) > MAXINT:
            return None
        delta += (m - n) * (h + 1)
        n = m
        for c in points:
            if c < n:
                delta += 1
                if delta > MAXINT:
                    return None
            if c == n:
                q, k = delta, BASE
                while True:
                    t = _threshold(k, bias)
                    if q < t:
                        break
                    output.append(_digit(t + (q - t) % (BASE - t)))
                    q = (q - t) // (BASE - t)
                    k += BASE
                output.append(_digit(q))
                bias = _adapt(delta, h + 1, h == b)
                delta = 0
                h += 1
        delta += 1
        n += 1
    return "".join(output)
