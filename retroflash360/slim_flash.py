"""Write de um Lite-On DG-16D4S DESBLOQUEADO (placa furada/"Unlocked PCB").

Mesmo procedimento do WriteSlimFirmware do JungleFlasher:

  1. Unlock + intro vendor do Slim (0xD9/0x89 → 0x72), ID da flash, status SPI.
     Status 0x8C/0x8E = flash travada: a placa NÃO está desbloqueada → para aqui.
  2. O setor 0x3E000 do Target vira a versão "dump online" (conforme a revisão).
  3. Apaga o chip inteiro e grava os 256 KB (pacote 0x74 do X360USB PRO).
  4. Outro; o drive volta já com o dump online ligado; lê os 256 KB por ATAPI
     (FD 0F 'PLDS' banco/metade) e compara com o que foi gravado.
  5. Intro de novo, limpa o status SPI, apaga e regrava só o setor 0x3E000 original.
  6. Outro; confere a chave no drive (página 0x3B) e lê o setor 0x3E000 pelo canal
     seguro para confirmar que voltou ao original.

Os comandos vendor do D4S são outros que os do Phat: escrever 0x68, ler 0x91,
SPI 0x1B (um passo só). Pacotes do X360USB PRO: 0x71/0x72/0x73/0x74.
"""

from __future__ import annotations

import hashlib
import time
from typing import Callable

from . import slim_dados as D
from .mtk import CHIPS_FLASH
from .slim import (ErroSlim, SlimKey, chave_do_setor, hexa, revisao_d4s, SETOR_CHAVE_D4S, SERIAL_D4S)
from .util import TAMANHO_FIRMWARE

PRONTO = 0x72
BASE = 0x8800


class VendorD4S:
    def __init__(self, s: SlimKey) -> None:
        self.s, self.p, self.dev = s, s.p, s.dev

    def _espera(self, voltas: int = 0x200) -> bool:
        for _ in range(voltas + 1):
            if self.p.le_reg(7) & 0xFF == PRONTO:
                return True
        return False

    def escreve(self, endereco: int, dado: int) -> None:
        p = self.p
        p.escreve_reg(6, self.dev)
        p.escreve_reg(4, endereco & 0xFF)
        p.escreve_reg(5, (endereco >> 8) & 0xFF)
        p.escreve_reg(3, dado & 0xFF)
        p.escreve_reg(7, 0x68)
        p.escreve_reg(6, self.dev)
        if not self._espera():
            raise ErroSlim(f"D4S não confirmou a escrita vendor em 0x{endereco:04X}.")

    def le(self, endereco: int) -> int:
        p = self.p
        p.escreve_reg(6, self.dev)
        p.escreve_reg(4, endereco & 0xFF)
        p.escreve_reg(5, (endereco >> 8) & 0xFF)
        p.escreve_reg(7, 0x91)
        p.escreve_reg(6, self.dev)
        if not self._espera():
            raise ErroSlim(f"D4S não respondeu a leitura vendor em 0x{endereco:04X}.")
        return p.le_reg(3) & 0xFF

    def spi(self, features: int, contador: int, meio: int, alto: int) -> None:
        p = self.p
        p.escreve_reg(6, self.dev)
        p.escreve_reg(1, features)
        p.escreve_reg(2, contador)
        p.escreve_reg(3, 0)
        p.escreve_reg(4, meio)
        p.escreve_reg(5, alto)
        p.escreve_reg(7, 0x1B)
        p.escreve_reg(6, self.dev)
        if not self._espera(0x50000):
            raise ErroSlim("Comando SPI do D4S não terminou.")

    def status_spi(self) -> int:
        self.escreve(BASE, 5)
        self.spi(1, 0, 1, 0)
        return self.le(1)

    def espera_status(self, valor: int, segundos: float = 30.0) -> None:
        fim = time.monotonic() + segundos
        st = -1
        while time.monotonic() < fim:
            st = self.status_spi()
            if st == valor:
                return
            time.sleep(0.001)
        raise ErroSlim(f"Status SPI ficou 0x{st:02X} (esperado 0x{valor:02X}).")

    def id_flash(self) -> tuple[int, int]:
        for a, v in enumerate((0x90, 0, 0, 0)):
            self.escreve(a, v)
        self.spi(4, 0, 2, 0)
        time.sleep(0.2)
        return self.le(4), self.le(5)

    def write_enable(self) -> None:
        self.escreve(BASE, 6)
        self.spi(1, 0, 0, 0)
        self.espera_status(2)

    def apaga_chip(self) -> None:
        self.write_enable()
        self.escreve(BASE, 0xC7)
        self.spi(1, 0, 0, 0)
        self.espera_status(0, 60)

    def apaga_setor_3e000(self) -> None:
        self.write_enable()
        for a, v in enumerate((0x20, 0x03, 0xE0, 0x00)):
            self.escreve(BASE + a, v)
        self.spi(4, 0, 0, 0)
        self.espera_status(0)

    def limpa_status(self) -> None:
        """ClearSlimSpiStatus: WREN, grava status 0, confere."""
        self.escreve(BASE, 6)
        self.spi(1, 0, 0, 0)
        self.escreve(BASE, 1)
        self.escreve(BASE + 1, 0)
        self.spi(2, 0, 0, 0)
        st = self.status_spi()
        if not st & 0x80:
            time.sleep(0.5)
            st = self.status_spi()
            if st == 0:
                return
        raise ErroSlim(f"Não consegui zerar o status SPI (0x{st:02X}).")

    def grava_pagina(self, banco: int, pagina: int, dados: bytes) -> None:
        pac = bytes([0x74, PRONTO, 2, banco, pagina, 0]) + dados[:256]
        for _ in range(8):
            r = self.p.pacote_bruto(pac, 2)
            if len(r) >= 2 and r[0] == 0x74 and r[1] == PRONTO:
                return
        raise ErroSlim(f"Gravação falhou no banco {banco}, página 0x{pagina:02X}.")

    def grava(self, img: bytes, progresso: Callable[[int, int], None] | None = None,
              paginas=None) -> None:
        lista = paginas or [(b, pg) for b in range(4) for pg in range(256)]
        for n, (b, pg) in enumerate(lista, 1):
            pos = b * 0x10000 + pg * 0x100
            self.grava_pagina(b, pg, img[pos:pos + 0x100])
            if progresso and n % 16 == 0:
                progresso(n, len(lista))


def dump_online(s: SlimKey, progresso: Callable[[int, int], None] | None = None) -> bytes:
    """DumpSlimFlashBanks: 8 comandos ATAPI de 32 KB (só com o setor 0x3E000 'online')."""
    img = bytearray(TAMANHO_FIRMWARE)
    for banco in range(4):
        for metade in range(2):
            cdb = bytes([0xFD, 0x0F, 0x50, 0x4C, 0x44, 0x53, banco * 16 + metade * 8, 0, 16])
            s.ata.pacote_saida(cdb, bytes(16))
            dados = s.ata.le_pio(0x8000)
            if len(dados) != 0x8000:
                raise ErroSlim(f"Dump online veio curto no banco {banco} ({len(dados)} bytes).")
            pos = banco * 0x10000 + metade * 0x8000
            img[pos:pos + 0x8000] = dados
            if progresso:
                progresso(banco * 2 + metade + 1, 8)
    try:
        s.ata.pacote_saida(bytes([0xFD, 0x0F, 0x50, 0x4C, 0x44, 0x53, 0x77, 0, 16]), bytes(16))
    except Exception:  # noqa: BLE001  (o JF manda e ignora)
        pass
    return bytes(img)


def setor_online(rev: str, setor: bytes) -> bytes:
    """Versão 'dump online' do setor 0x3E000 de um D4S stock."""
    h = hashlib.md5(setor).hexdigest()
    p = bytearray(setor)
    if rev == "9504" and h == D.SETOR_STOCK_A:
        for i, x in enumerate(D.XOR_3E600):
            p[0x600 + i] ^= x
    elif rev in ("0225", "0401", "1071") and h == D.SETOR_VAZIO:
        p[0x800:0x854] = D.BLOCO_3E800_0225
    elif rev == "0272" and h == D.SETOR_VAZIO:
        p[0x800:0x854] = D.BLOCO_3E800_0272
    elif rev == "0272" and h == D.SETOR_STOCK_B:
        for i, x in enumerate(D.XOR_3E810):
            p[0x810 + i] ^= x
    else:
        raise ErroSlim(f"O setor 0x3E000 do Target ({rev}) não é o stock conhecido; o Write foi cancelado "
                       "(use um firmware D4S stock como Target).")
    return bytes(p)


def _espera_drive(segundos: float = 3.0) -> None:
    time.sleep(segundos)


def grava_d4s(porta, img: bytes, ck3i=None, aviso: Callable[[str], None] | None = None,
              progresso: Callable[[int, int], None] | None = None) -> list[str]:
    """Grava um firmware DG-16D4S stock (já com o Spoof) numa placa D4S desbloqueada e confere."""
    aviso = aviso or (lambda _t: None)
    if len(img) != TAMANHO_FIRMWARE:
        raise ErroSlim("O Target precisa ter 256 KB.")
    rev = revisao_d4s(img)
    if rev is None:
        raise ErroSlim("O Target não é um firmware DG-16D4S stock.")
    original_3e = img[0x3E000:0x3F000]
    patch = setor_online(rev, original_3e)
    escrito = img[:0x3E000] + patch + img[0x3F000:]
    chave = chave_do_setor(rev, img[SETOR_CHAVE_D4S:SETOR_CHAVE_D4S + 0x1000], img[SERIAL_D4S + 1:SERIAL_D4S + 17])

    porta.assume_leitor()
    s = SlimKey(porta, aviso=aviso)
    inq = s.inquiry()
    if b"DG-16D4S" not in inq[8:36]:
        raise ErroSlim("O drive conectado não responde como DG-16D4S.")
    from .ata import ErroATA
    try:
        s.unlock(inq)
    except ErroATA:
        aviso("Unlock recusado; seguindo para a intro.")
    s.entra_vendor(False, ck3i)
    v = VendorD4S(s)
    fab, disp = v.id_flash()
    nome = CHIPS_FLASH.get((fab, disp), ("desconhecida", 0))[0]
    aviso(f"Flash: {nome} (0x{fab:02X} 0x{disp:02X})")
    if (fab, disp) not in CHIPS_FLASH:
        s.outro()
        raise ErroSlim("Chip de flash desconhecido; Write cancelado por segurança.")
    st = v.status_spi()
    if st in (0x8C, 0x8E):
        s.outro()
        raise ErroSlim(f"Flash travada (status SPI 0x{st:02X}): esta placa NÃO está desbloqueada. "
                       "O D4S stock só aceita gravação com a PCB desbloqueada.")
    notas = [f"D4S {rev}: flash {nome}, status SPI 0x{st:02X}."]

    aviso("Apagando a flash...")
    v.apaga_chip()
    aviso("Gravando 256 KB...")
    v.grava(escrito, progresso)
    time.sleep(0.5)
    s.outro()
    _espera_drive()
    aviso("Conferindo pela leitura online...")
    lido = dump_online(s, progresso)
    if lido != escrito:
        n = sum(a != b for a, b in zip(lido, escrito))
        raise ErroSlim(f"Conferência falhou: {n} bytes diferentes. O drive ficou com o setor 0x3E000 de "
                       "dump online; NÃO desligue, regrave.")
    notas.append("Gravação conferida pela leitura online (256 KB idênticos).")

    aviso("Devolvendo o setor 0x3E000 original...")
    try:
        s.unlock(inq)        # o fim do dump online manda um 'unlock' zerado; refaz o certo
    except ErroATA:
        pass
    st = s.intro()
    if st != PRONTO:
        s.entra_vendor(False, ck3i)
    v.limpa_status()
    v.apaga_setor_3e000()
    v.grava(img, paginas=[(3, pg) for pg in range(0xE0, 0xF0)])
    s.outro()
    _espera_drive()
    if not s.confere_chave(chave):
        raise ErroSlim(f"O drive não confirmou a chave {hexa(chave)} depois da gravação.")
    notas.append(f"Drive confirmou a chave {hexa(chave)}.")
    try:
        cmd = bytearray(16)
        cmd[13], cmd[14] = 16, 1
        s.troca_segura(0x24, bytes(cmd), 0x21)
    except ErroSlim:
        pass
    setor = bytearray()
    for sec in range(16, 32):
        for off in range(0, 0x100, 16):
            setor += s.le_bloco_seguro(0, sec, off)
    if bytes(setor) != original_3e:
        raise ErroSlim("O setor 0x3E000 não voltou ao original (conferência pelo canal seguro).")
    notas.append("Setor 0x3E000 original devolvido e conferido.")
    return notas
