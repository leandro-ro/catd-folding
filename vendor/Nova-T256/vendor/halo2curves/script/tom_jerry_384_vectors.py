"""Generate CPU test vectors with Sage 10.9.

sage -python script/tom_jerry_384_vectors.py /path/to/t256-cycle-curve > src/t384/vectors.json
"""
import hashlib
import itertools
import json
import sys
from pathlib import Path

from sage.all import EllipticCurve, GF, PolynomialRing, ZZ


def hash_to_field(dst, message, field):
    # RFC 9380 expand_message_xmd with SHA-384, L=72 and count=2.
    dst += bytes([len(dst)])
    b0 = hashlib.sha384(bytes(128) + message + bytes([0, 144, 0]) + dst).digest()
    output = bytearray()
    previous = bytes(48)
    for i in (1, 2, 3):
        block = bytes(a ^ b for a, b in zip(b0, previous))
        previous = hashlib.sha384(block + bytes([i]) + dst).digest()
        output.extend(previous)
    return [field(int.from_bytes(output[i:i + 72], 'big')) for i in (0, 72)]


def coordinates(point):
    return [format(int(v), '096x') for v in point.xy()]


def vectors(repo, name, filename):
    params = dict(line.split(None, 1) for line in (repo / 'curves' / filename).read_text().splitlines())
    p, order, a, b, gx, gy = (int(params[k], 16) for k in ('p', 'l', 'a', 'b', 'gx', 'gy'))
    field = GF(p)
    curve = EllipticCurve(field, [a, b])
    base = curve(gx, gy)
    assert base != curve(0) and order * base == curve(0)
    # Certify ff::PrimeField's multiplicative generator with the construction's factors.
    remaining = p - 1
    factors = []
    for prime in map(int, (repo / 'verify-out' / filename / 'primes').read_text().split()):
        if remaining % prime == 0:
            assert ZZ(prime).is_prime()
            factors.append(prime)
            while remaining % prime == 0:
                remaining //= prime
    assert remaining == 1
    generator = next(n for n in itertools.count(2) if all(pow(n, (p-1)//f, p) != 1 for f in factors))

    x = PolynomialRing(field, 'x').gen()
    g = x**3 + a*x + b

    def valid(z):
        return z != -1 and not z.is_square() and (g-z).is_irreducible() and g(b/(z*a)).is_square()

    if name == 't384':
        z = next(field(n) for i in itertools.count(1) for n in (i, -i) if valid(field(n)))
    else:
        z = field(-20)
    assert valid(z)

    def map_u(u):
        denominator = z**2 * u**4 + z * u**2
        x1 = b/(z*a) if denominator == 0 else (-field(b)/a) * (1 + 1/denominator)
        x = x1 if g(x1).is_square() else z * u**2 * x1
        y = g(x).sqrt()
        return curve(x, y if int(u) % 2 == int(y) % 2 else -y)

    inputs = [field(0), field(1), field(-1), field(2)]
    if (-1/z).is_square():
        u = (-1/z).sqrt()
        inputs += [u, -u]
    maps = [[format(int(u), '096x'), *coordinates(map_u(u))] for u in sorted(set(inputs), key=int)]
    if name == 'jerry384':
        record = json.loads((repo / 'verify-out/construction384.json').read_text())
        published = [[format(int(v[k], 16), '096x') for k in ('u', 'x', 'y')]
                     for v in record['jerry_swu']['map_vectors']]
        assert maps == published
    label_seed = hashlib.shake_256(b'wp1-vectors').digest(32)
    hashes = []
    for prefix, message in [(b'', b''), (b'', b'abc'), (b'from_uniform_bytes', label_seed)]:
        dst = prefix + name.upper().encode() + b'_XMD:SHA-384_SSWU_RO_'
        point = sum((map_u(u) for u in hash_to_field(dst, message, field)), curve(0))
        hashes.append([prefix.decode(), message.hex(), *coordinates(point)])
    scalars = [2**383 + 7, order - 2, 2**319 + 1]
    msm = sum(((i+1) * k * base for i, k in enumerate(scalars)), curve(0))
    return dict(generator=generator, maps=maps, hashes=hashes, msm=coordinates(msm))


if __name__ == '__main__':
    repo = Path(sys.argv[1])
    print(json.dumps({name: vectors(repo, name, source) for name, source in
                      [('t384', 'tom384'), ('jerry384', 'tom384-partner-2')]}, indent=2))
