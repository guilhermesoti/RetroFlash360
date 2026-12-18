"""AES-128 em Python puro (um bloco de 16 bytes por vez).

O SlimKey usa AES em quase tudo: senha de unlock, canal seguro (MODE SELECT /
MODE SENSE), conferência da chave e o setor de chave criptografado dos Lite-On
DG-16D4S 0225/0401/1071. São poucos blocos, então Python puro dá conta e o .exe
não precisa de biblioteca de criptografia.

As funções `cbc_cifra` / `cbc_decifra` são o "AesEncryptCbcBlock" do
JungleFlasher: um único bloco em CBC (o bloco XOR o IV, depois AES).
"""

from __future__ import annotations


def _xtime(a: int) -> int:
    a <<= 1
    return (a ^ 0x1B) & 0xFF if a & 0x100 else a


def _mul(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _monta_sbox() -> tuple[bytes, bytes]:
    sbox = bytearray(256)
    p = q = 1
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)          # p *= 3
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09                                                     # q /= 3
        x = q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4))
        sbox[p] = (x ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63
    inv = bytearray(256)
    for i, v in enumerate(sbox):
        inv[v] = i
    return bytes(sbox), bytes(inv)


SBOX, SBOX_INV = _monta_sbox()
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _expande(chave: bytes) -> list[bytes]:
    if len(chave) < 16:
        raise ValueError("chave AES-128 precisa de 16 bytes")
    w = [list(chave[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= _RCON[i // 4 - 1]
        w.append([a ^ b for a, b in zip(w[i - 4], t)])
    return [bytes(sum(w[r * 4:r * 4 + 4], [])) for r in range(11)]


_CACHE: dict[bytes, list[bytes]] = {}


def _rodadas(chave: bytes) -> list[bytes]:
    chave = bytes(chave[:16])
    r = _CACHE.get(chave)
    if r is None:
        if len(_CACHE) > 256:
            _CACHE.clear()
        r = _CACHE[chave] = _expande(chave)
    return r


def cifra_bloco(chave: bytes, bloco: bytes) -> bytes:
    rk = _rodadas(chave)
    s = [b ^ k for b, k in zip(bloco[:16], rk[0])]
    for rodada in range(1, 11):
        s = [SBOX[b] for b in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]               # ShiftRows
        if rodada != 10:
            m = []
            for c in range(4):
                a = s[c * 4:c * 4 + 4]
                m += [_mul(a[0], 2) ^ _mul(a[1], 3) ^ a[2] ^ a[3],
                      a[0] ^ _mul(a[1], 2) ^ _mul(a[2], 3) ^ a[3],
                      a[0] ^ a[1] ^ _mul(a[2], 2) ^ _mul(a[3], 3),
                      _mul(a[0], 3) ^ a[1] ^ a[2] ^ _mul(a[3], 2)]
            s = m
        s = [b ^ k for b, k in zip(s, rk[rodada])]
    return bytes(s)


def decifra_bloco(chave: bytes, bloco: bytes) -> bytes:
    rk = _rodadas(chave)
    s = [b ^ k for b, k in zip(bloco[:16], rk[10])]
    for rodada in range(9, -1, -1):
        s = [s[(i - 4 * (i % 4)) % 16] for i in range(16)]               # InvShiftRows
        s = [SBOX_INV[b] for b in s]
        s = [b ^ k for b, k in zip(s, rk[rodada])]
        if rodada:
            m = []
            for c in range(4):
                a = s[c * 4:c * 4 + 4]
                m += [_mul(a[0], 14) ^ _mul(a[1], 11) ^ _mul(a[2], 13) ^ _mul(a[3], 9),
                      _mul(a[0], 9) ^ _mul(a[1], 14) ^ _mul(a[2], 11) ^ _mul(a[3], 13),
                      _mul(a[0], 13) ^ _mul(a[1], 9) ^ _mul(a[2], 14) ^ _mul(a[3], 11),
                      _mul(a[0], 11) ^ _mul(a[1], 13) ^ _mul(a[2], 9) ^ _mul(a[3], 14)]
            s = m
    return bytes(s)


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def cbc_cifra(chave: bytes, iv: bytes, bloco: bytes) -> bytes:
    """Um bloco em CBC: AES(bloco XOR iv)."""
    return cifra_bloco(chave, xor(bloco[:16], iv[:16]))


def cbc_decifra(chave: bytes, iv: bytes, bloco: bytes) -> bytes:
    """Um bloco em CBC: AES⁻¹(bloco) XOR iv."""
    return xor(decifra_bloco(chave, bloco[:16]), iv[:16])
