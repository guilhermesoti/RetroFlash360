"""Chave do leitor (DVD key) tirada do KeyVault do console.

Quando a placa do leitor original está morta, a chave pode sair do próprio console:
o KeyVault (KV) da NAND guarda a mesma chave de 16 bytes que o leitor usa.

- KV descriptografado (KV_dec.bin do J-Runner/JungleFlasher): chave no offset 0x100.
- KV criptografado (KV_en.bin ou direto da NAND): precisa da CPU key do console.
  Algoritmo: chave RC4 = HMAC-SHA1(CPU key, 16 primeiros bytes do KV)[:16];
  os 16 primeiros bytes ficam como estão e o resto é decifrado com RC4.
- Conferência: com a CPU key certa, o número de série do console aparece em 0xB0
  (12 dígitos ASCII). Com a CPU key errada sai lixo.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

TAMANHO_KV = 0x4000
OFFSET_KV_NA_NAND = 0x4000      # na imagem da NAND sem os bytes de ECC (spare)
OFFSET_DVD_KEY = 0x100
OFFSET_SERIAL_CONSOLE = 0xB0


class ErroKV(Exception):
    pass


def _rc4(chave: bytes, dados: bytes) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + chave[i % len(chave)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    i = j = 0
    saida = bytearray(len(dados))
    for n, b in enumerate(dados):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        saida[n] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(saida)


def tira_ecc(nand: bytes) -> bytes:
    """Remove os 16 bytes de spare/ECC que vêm depois de cada página de 512 bytes.

    Dumps de NAND do 360 (16 MB, 64 MB, 256/512 MB lidos como 64 MB) têm o formato
    512 bytes de dados + 16 de spare. Se o arquivo não tiver spare, volta igual.
    """
    if len(nand) % 0x4200 != 0:
        return nand
    return b"".join(nand[i:i + 0x200] for i in range(0, len(nand), 0x210))


def kv_da_nand(nand: bytes) -> bytes:
    limpo = tira_ecc(nand)
    if len(limpo) < OFFSET_KV_NA_NAND + TAMANHO_KV:
        raise ErroKV("Arquivo pequeno demais para ser um dump de NAND.")
    return limpo[OFFSET_KV_NA_NAND:OFFSET_KV_NA_NAND + TAMANHO_KV]


def le_cpu_key(texto: str) -> bytes:
    limpo = texto.strip().replace(" ", "").replace("-", "")
    try:
        chave = bytes.fromhex(limpo)
    except ValueError as e:
        raise ErroKV("CPU key inválida: use 32 caracteres hexadecimais.") from e
    if len(chave) != 16:
        raise ErroKV("CPU key inválida: precisa ter 16 bytes (32 caracteres hexa).")
    return chave


def descriptografa_kv(kv_cripto: bytes, cpu_key: bytes) -> bytes:
    if len(kv_cripto) < TAMANHO_KV:
        raise ErroKV(f"KV com {len(kv_cripto)} bytes; o esperado é {TAMANHO_KV}.")
    kv_cripto = kv_cripto[:TAMANHO_KV]
    chave_rc4 = hmac.new(cpu_key, kv_cripto[:0x10], hashlib.sha1).digest()[:0x10]
    return kv_cripto[:0x10] + _rc4(chave_rc4, kv_cripto[0x10:])


def criptografa_kv(kv_dec: bytes, cpu_key: bytes) -> bytes:
    """O caminho inverso (RC4 é simétrico). Usado nos testes."""
    return descriptografa_kv(kv_dec, cpu_key)


def serial_console(kv_dec: bytes) -> str | None:
    """Número de série do console (12 dígitos) se o KV estiver mesmo descriptografado."""
    s = kv_dec[OFFSET_SERIAL_CONSOLE:OFFSET_SERIAL_CONSOLE + 12]
    try:
        t = s.decode("ascii")
    except UnicodeDecodeError:
        return None
    return t if t.isdigit() else None


@dataclass
class ResultadoKV:
    dvd_key: bytes
    serial_console: str | None
    kv_dec: bytes

    @property
    def confiavel(self) -> bool:
        k = self.dvd_key
        return self.serial_console is not None and k not in (b"\x00" * 16, b"\xff" * 16)


def extrai_dvd_key(dados: bytes, cpu_key: bytes | None = None) -> ResultadoKV:
    """Recebe um KV_dec, um KV_en (com CPU key) ou um dump de NAND (com CPU key)."""
    if len(dados) > TAMANHO_KV:            # NAND inteira
        if cpu_key is None:
            raise ErroKV("Para tirar a chave de uma NAND é preciso informar a CPU key.")
        kv = descriptografa_kv(kv_da_nand(dados), cpu_key)
    elif serial_console(dados) is not None:  # já está descriptografado
        kv = dados[:TAMANHO_KV]
    else:
        if cpu_key is None:
            raise ErroKV("Este KV está criptografado: informe a CPU key do console.")
        kv = descriptografa_kv(dados, cpu_key)
    res = ResultadoKV(kv[OFFSET_DVD_KEY:OFFSET_DVD_KEY + 16], serial_console(kv), kv)
    if res.serial_console is None:
        raise ErroKV("O KV não descriptografou direito: confira a CPU key (não é deste console?).")
    return res


OFFSET_OSIG = 0xC8A        # cópia do INQUIRY do leitor original (05 80 00 32 ... "PLDS    DG-16D5S        1532")


def osig_do_kv(kv_dec: bytes) -> str | None:
    """Identificação do leitor original do console, guardada no KV (ex.: 'PLDS    DG-16D5S        1532')."""
    q = kv_dec[OFFSET_OSIG:OFFSET_OSIG + 36]
    if len(q) < 36 or q[0] != 0x05 or q[1] != 0x80 or q[3] != 0x32:
        return None
    texto = q[8:36].split(b"\x00")[0].decode("ascii", "replace").rstrip()
    return texto or None
