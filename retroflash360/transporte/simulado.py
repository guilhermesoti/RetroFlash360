"""Leitor e X360USB PRO simulados, para testar tudo sem hardware.

O simulador responde no nível dos PACOTES USB do X360USB PRO, então os testes
passam pelo mesmo código que fala com o adaptador de verdade. O leitor simulado
responde IDENTIFY PACKET DEVICE (0xA1) e INQUIRY (pacote ATAPI 0x12) com os
dados que você der, por exemplo os Identify.bin e Inquiry.bin do JungleFlasher.
"""

from __future__ import annotations

from .base import (REG_COMANDO, REG_CONTADOR, REG_DADOS, REG_DISPOSITIVO, REG_ERRO, REG_LBA_ALTO,
                   REG_LBA_BAIXO, REG_LBA_MEIO, ST_DRDY, ST_DRQ, ST_ERR)
from .x360usb import CanalUSB


class LeitorSimulado:
    def __init__(self, identify: bytes, inquiry: bytes) -> None:
        self.identify = identify[:512].ljust(512, b"\x00")
        self.inquiry = inquiry[:96].ljust(96, b"\x00")
        self.regs = {r: 0 for r in range(8)}
        self.regs[REG_COMANDO] = ST_DRDY | 0x10
        self.saida = b""      # dados que o leitor vai entregar
        self.entrada = b""    # dados recebidos (CDB do pacote ATAPI)
        self.esperando_cdb = False

    def _status(self, valor: int) -> None:
        self.regs[REG_COMANDO] = valor

    def _entrega(self, dados: bytes) -> None:
        self.saida = dados
        self.regs[REG_LBA_MEIO] = len(dados) & 0xFF
        self.regs[REG_LBA_ALTO] = (len(dados) >> 8) & 0xFF
        self.regs[REG_CONTADOR] = 0x02  # I/O=1: dados indo para o PC
        self._status(ST_DRDY | ST_DRQ)

    def _erro(self) -> None:
        self.regs[REG_ERRO] = 0x04  # comando abortado
        self._status(ST_DRDY | ST_ERR)

    def escreve_reg(self, reg: int, valor: int) -> None:
        if reg != REG_COMANDO:
            self.regs[reg] = valor & 0xFF
            return
        if valor == 0xA1:                     # IDENTIFY PACKET DEVICE
            self._entrega(self.identify)
        elif valor == 0xA0:                   # PACKET: espera 12 bytes de CDB
            self.esperando_cdb, self.entrada = True, b""
            self.regs[REG_CONTADOR] = 0x01    # C/D=1: é o pacote de comando
            self._status(ST_DRDY | ST_DRQ)
        else:
            self._erro()

    def le_reg(self, reg: int) -> int:
        return self.regs[reg]

    def le_dados(self, n: int) -> bytes:
        dados, self.saida = self.saida[:n], self.saida[n:]
        if not self.saida:
            self._status(ST_DRDY)
        return dados.ljust(n, b"\x00")

    def escreve_dados(self, dados: bytes) -> None:
        if not self.esperando_cdb:
            return
        self.entrada += dados
        if len(self.entrada) >= 12:
            self.esperando_cdb = False
            self._executa(self.entrada[:12])

    def _executa(self, cdb: bytes) -> None:
        if cdb[0] == 0x12 and cdb[5] == 0xC0:  # INQUIRY (leitor de Xbox exige controle 0xC0)
            self._entrega(self.inquiry[:cdb[4]])
        elif cdb[0] == 0x00:                  # TEST UNIT READY
            self._status(ST_DRDY)
        else:
            self._erro()


class CanalSimulado(CanalUSB):
    """Fala o protocolo do X360USB PRO com um LeitorSimulado atrás."""

    def __init__(self, leitor: LeitorSimulado | None) -> None:
        self.leitor = leitor
        self._resposta = b""
        self.pacotes = 0

    def escreve(self, p: bytes) -> None:
        self.pacotes += 1
        c, lr = p[0], self.leitor
        if c in (0x01, 0x02):
            self._resposta = bytes([c])
        elif 0x20 <= c < 0x28:
            reg = c - 0x20
            if lr is None:
                v = 0x7F if reg == 7 else 0xFF   # barramento flutuando: sem leitor
            elif reg == REG_DADOS:
                d = lr.le_dados(2)
                v = d[0] | (d[1] << 8)
            else:
                v = lr.le_reg(reg)
            self._resposta = bytes([c, v & 0xFF, (v >> 8) & 0xFF])
        elif 0x10 <= c < 0x1A:
            if lr is not None:
                lr.escreve_reg(c - 0x10, p[1] | (p[2] << 8))
            self._resposta = bytes([c])
        elif c == 0x40:
            self._resposta = lr.le_dados(p[1]) if lr else b"\xff" * p[1]
        elif c in (0x50, 0x51, 0x52, 0x53, 0x54) and hasattr(lr, "pacote_vendor"):
            self._resposta = lr.pacote_vendor(p)
        elif c == 0x41:
            if lr is not None:
                lr.escreve_dados(p[2:2 + p[1]])
            self._resposta = bytes([c, p[1]])
        else:
            self._resposta = b""

    def le(self, n: int) -> bytes:
        r, self._resposta = self._resposta, b""
        return r


class LeitorMTKSimulado:
    """Lite-On Phat em modo vendor, com uma flash SPI de 256 KB (só leitura)."""

    BASE = 0x8800

    def __init__(self, flash: bytes, id_flash=(0xEF, 0x11), status_spi=0x00,
                 intro_ok_depois: int = 0) -> None:
        self.flash = bytearray(flash)
        self.id_flash = id_flash
        self.status_spi = status_spi
        self.regs = {r: 0 for r in range(9)}
        self.regs[7] = ST_DRDY | 0x10
        self.vendor = False
        self.buf = bytearray(0x10000)
        self.intros_ate_ok = intro_ok_depois   # simula precisar ligar/desligar o leitor
        self.erros_pagina = 0                   # simula pacotes ruins
        self.wel = False
        self.liteon_erase_pedido = False
        self.apagou = False
        self.so_na_partida = False
        self.erase_quebrado = False  # simula chip que não apaga   # LTU2 azul: a intro só vale como 1º comando depois de ligar
        self._energia = True
        self._boot = 0
        self._janela = False

    def desligou(self) -> None:
        self._energia, self.vendor = False, False

    def ligou(self) -> None:
        self._energia, self._boot, self._janela = True, 15, True

    def le_reg(self, reg: int) -> int:
        if not self._energia:
            return 0x80
        if self._boot:
            self._boot -= 1
            return 0x80
        return self.regs[reg]

    def escreve_reg(self, reg: int, valor: int) -> None:
        valor &= 0xFF
        if not self._energia or self._boot:
            return
        if reg == 7 and self.so_na_partida and not self.vendor:
            janela, self._janela = self._janela, False
            if not (janela and valor == 0x80 and self.regs[3] == 0x2A):
                self.regs[7] = 0x51
                return
        if reg != 7:
            self.regs[reg] = valor
            if reg == 8 and valor == 0 and not self.vendor:
                self.regs[7] = ST_DRDY | 0x10
            return
        if valor == 0x80 and self.regs[3] == 0x2E:      # Lite-On Erase
            self.liteon_erase_pedido = True
            self.vendor = True
            self.status_spi = 0x00
            self.regs[7] = 0x72
            return
        if valor == 0x80 and self.regs[3] == 0x2A:
            if self.intros_ate_ok > 0:
                self.intros_ate_ok -= 1
                self.regs[7] = 0x51
            else:
                self.vendor = True
                self.regs[7] = 0x72
        elif not self.vendor:
            self.regs[7] = ST_DRDY | ST_ERR
        elif valor == 1:
            self.buf[(self.regs[5] << 8) | self.regs[4]] = self.regs[3]
        elif valor == 0:
            end = (self.regs[5] << 8) | self.regs[4]
            self.regs[3] = self.buf[end] if end != 1 else self.buf[self.BASE + 1]
        elif valor == 5:
            self._spi()
        elif valor == 0x81:
            self.vendor = False
            self.regs[7] = ST_DRDY | 0x10

    def _spi(self) -> None:
        b = self.BASE
        op = self.buf[b]
        if op == 0x90:
            self.buf[b + 4], self.buf[b + 5] = self.id_flash
        elif op == 0x05:
            self.buf[b + 1] = self.status_spi | (0x02 if self.wel else 0)
        elif op == 0x06:
            self.wel = True
        elif op == 0x01 and self.wel:
            self.status_spi = self.buf[b + 1]
            self.wel = False
        elif op in (0xC7, 0x60, 0x62) and self.wel and not self.status_spi & 0x0C:
            if not self.erase_quebrado:
                self.flash[:] = b"\xff" * len(self.flash)
            self.wel = False
            self.apagou = True
        elif op == 0x03:
            pos = (self.buf[b + 1] << 16) | (self.buf[b + 2] << 8) | self.buf[b + 3]
            self.buf[b + 4:b + 0x104] = self.flash[pos:pos + 0x100]

    def pacote_vendor(self, p: bytes) -> bytes:
        c, pronto = p[0], p[1]
        if not self.vendor or pronto != 0x72:
            return bytes([c, 0, 0xFF])
        if c == 0x51:
            n, a = p[3], p[4] | (p[5] << 8)
            self.buf[self.BASE + a:self.BASE + a + n] = p[6:6 + n]
            return bytes([0x51, 0, pronto, 0, 0, 0])
        if c == 0x52:
            self._spi()
            return bytes([0x52, 0, pronto, 0, 0, 0, 0])
        if c == 0x54:
            banco, pag = p[3], p[4]
            if not self.status_spi & 0x0C:
                pos = banco * 0x10000 + pag * 0x100
                for i, v in enumerate(p[6:6 + 256]):
                    self.flash[pos + i] &= v     # flash NOR: gravar só zera bits
            return bytes([0x54, pronto])
        if c == 0x53:
            dados = bytes(self.buf[self.BASE + 4:self.BASE + 0x104])
            marca = pronto
            if self.erros_pagina:
                self.erros_pagina -= 1
                marca = 0
            r = bytearray(286)
            for i, (ini, tam) in enumerate(((0, 58), (58, 58), (116, 58), (174, 58), (232, 24))):
                r[i * 64] = 0x53
                r[i * 64 + 2] = marca
                r[i * 64 + 6:i * 64 + 6 + tam] = dados[ini:ini + tam]
            return bytes(r)
        return b""


# Mantido só para documentar quais registradores o simulador usa.
__all__ = ["LeitorSimulado", "CanalSimulado", "REG_DISPOSITIVO", "REG_LBA_BAIXO"]
