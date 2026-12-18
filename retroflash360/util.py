"""Funções pequenas usadas em todo o projeto."""

from __future__ import annotations

TAMANHO_FIRMWARE = 0x40000  # 256 KB: tamanho de todo firmware de leitor do Xbox 360


def hexa(dados: bytes) -> str:
    """Bytes em hexadecimal maiúsculo, sem espaços (formato do JungleFlasher)."""
    return dados.hex().upper()


def troca_pares(dados: bytes) -> bytes:
    """Troca os bytes de cada par.

    As strings do IDENTIFY ATA vêm com os bytes de cada palavra trocados
    ("LPSD" em vez de "PLDS"). Esta função desfaz isso.
    """
    b = bytearray(dados)
    for i in range(0, len(b) - 1, 2):
        b[i], b[i + 1] = b[i + 1], b[i]
    return bytes(b)


def texto(dados: bytes) -> str:
    """Bytes ASCII em texto legível, sem nulos/0xFF no fim."""
    return dados.split(b"\x00")[0].rstrip(b"\xff").decode("ascii", "replace").strip()


def le32(dados: bytes, pos: int) -> int:
    return int.from_bytes(dados[pos:pos + 4], "little")


def procura_inquiry(img: bytes, inicio: int, fim: int) -> int:
    """Procura um bloco INQUIRY de CD/DVD (05 80 00 32 .. 00 .. 00). Devolve -1 se não achar."""
    for i in range(inicio, fim):
        if (img[i] == 0x05 and img[i + 1] == 0x80 and img[i + 2] == 0x00
                and img[i + 3] == 0x32 and img[i + 5] == 0 and img[i + 7] == 0):
            return i
    return -1


def procura_identify(img: bytes, inicio: int, fim: int) -> int:
    """Procura um bloco IDENTIFY PACKET DEVICE (C0 85 00 00 00 00). Devolve -1 se não achar."""
    alvo = b"\xc0\x85\x00\x00\x00\x00"
    i = img.find(alvo, inicio, fim + len(alvo))
    return i if 0 <= i < fim else -1
