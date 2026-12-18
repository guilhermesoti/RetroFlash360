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
        elif c in (0x50, 0x51, 0x52, 0x53, 0x54, 0x70, 0x71, 0x72, 0x73, 0x74, 0x94) and hasattr(lr, "pacote_vendor"):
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


class LeitorSlimSimulado(LeitorSimulado):
    """Lite-On DG-16D4S/D5S stock: Unlock, intro vendor 0xD9/0x89, bloco de chave (0x94),
    conferência da chave (página 0x3B ou 0x28) e canal seguro (páginas 0x21/0x23)."""

    def __init__(self, identify: bytes, inquiry: bytes, chave: bytes, setor: bytes, serial: bytes,
                 hashes: list[bytes] | None = None, exige_unlock: bool = True) -> None:
        super().__init__(identify, inquiry)
        self.inquiry = inquiry[:116].ljust(116, b" ")
        self.chave, self.setor = chave, setor
        self.area3 = bytearray(b"\xff" * 0x1000)
        serial = serial[:224].ljust(224, b"\xff")
        self.area3[0x8D6:0x8D6 + 80] = serial[:80]
        self.area3[0x946:0x946 + 96] = serial[0x80:0xE0]
        self.hashes = hashes or []
        self.d5s = b"DG-16D5S" in inquiry[8:36]
        self.exige_unlock = exige_unlock
        self.destravado = False
        self.vendor = False
        self.respostas: dict[int, bytes] = {}
        self._saida_n = 0
        self._saida_cdb = b""
        self.log: list[str] = []
        # flash SPI (para o Write de D4S desbloqueado)
        self.flash: bytearray | None = None
        self.status_spi = 0x00
        self.wel = False
        self.vbuf = bytearray(0x10000)
        self.dumps_online: list[bytes] = []

    # registradores: intro/outro vendor
    def escreve_reg(self, reg: int, valor: int) -> None:
        if reg == 7 and valor in (0x89, 0x8D):
            ok = (valor == 0x89 and self.regs[3] == 0xD9) or (valor == 0x8D and self.regs[3] == 0x79)
            if ok and (self.destravado or not self.exige_unlock):
                self.vendor = True
                self.regs[7] = 0x72
            else:
                self.regs[7] = 0x51
            self.log.append(f"intro {valor:02X} -> {self.regs[7]:02X}")
            return
        if reg == 7 and valor in (0xF0, 0xBE):
            self.vendor = False
            self.regs[7] = 0x50
            return
        if reg == 7 and valor == 0x08:
            self.regs[7] = ST_DRDY | 0x10
            return
        if reg == 7 and valor in (0x68, 0x91, 0x1B):
            if not self.vendor:
                self.regs[7] = ST_DRDY | ST_ERR
                return
            end = (self.regs[5] << 8) | self.regs[4]
            end = end if end >= 0x8800 else 0x8800 + end
            if valor == 0x68:
                self.vbuf[end] = self.regs[3]
            elif valor == 0x91:
                self.regs[3] = self.vbuf[end]
            else:
                self._spi()
            self.regs[7] = 0x72
            return
        super().escreve_reg(reg, valor)

    def _spi(self) -> None:
        b, op, fl = 0x8800, self.vbuf[0x8800], self.flash
        if op == 0x90:
            self.vbuf[b + 4], self.vbuf[b + 5] = 0xEF, 0x11
        elif op == 0x05:
            self.vbuf[b + 1] = self.status_spi | (0x02 if self.wel else 0)
        elif op == 0x06:
            self.wel = True
        elif op == 0x01 and self.wel:
            self.status_spi, self.wel = self.vbuf[b + 1], False
        elif op == 0xC7 and self.wel and fl is not None and not self.status_spi & 0x0C:
            fl[:] = b"\xff" * len(fl)
            self.wel = False
            self.log.append("apagou chip")
        elif op == 0x20 and self.wel and fl is not None and not self.status_spi & 0x0C:
            pos = (self.vbuf[b + 1] << 16) | (self.vbuf[b + 2] << 8)
            fl[pos:pos + 0x1000] = b"\xff" * 0x1000
            self.wel = False
            self.log.append(f"apagou setor {pos:05X}")

    def pacote_vendor(self, p: bytes) -> bytes:
        if p[0] == 0x74 and self.vendor and self.flash is not None:
            if not self.status_spi & 0x0C:
                pos = p[3] * 0x10000 + p[4] * 0x100
                for i, v in enumerate(p[6:6 + 256]):
                    self.flash[pos + i] &= v
            return bytes([0x74, p[1]])
        if p[0] != 0x94 or not self.vendor:
            return bytes([p[0], 0, 0xFF])
        buf = bytearray(range(256))
        buf[117:120] = b"\x00\x00\x00"
        for i in range(16):
            buf[127 + i] = self.chave[i] ^ i
        r = bytearray(286)
        for i, (ini, tam) in enumerate(((0, 58), (58, 58), (116, 58), (174, 58), (232, 24))):
            r[i * 64] = 0x94
            r[i * 64 + 2] = p[1]
            r[i * 64 + 6:i * 64 + 6 + tam] = buf[ini:ini + tam]
        return bytes(r)

    # ATAPI com dados de saída
    def _pede_dados(self, cdb: bytes, n: int) -> None:
        self._saida_cdb, self._saida_n, self.entrada = cdb, n, b""
        self.regs[REG_CONTADOR] = 0x00
        self._status(ST_DRDY | ST_DRQ)

    def escreve_dados(self, dados: bytes) -> None:
        if self.esperando_cdb:
            return super().escreve_dados(dados)
        if not self._saida_n:
            return
        self.entrada += dados
        if len(self.entrada) >= self._saida_n:
            d, self._saida_n = self.entrada[:self._saida_n], 0
            self._recebeu(self._saida_cdb, d)
            if not self.saida and not self.regs[REG_COMANDO] & ST_ERR:
                self._status(ST_DRDY)

    def _executa(self, cdb: bytes) -> None:
        if cdb[0] == 0x12 and cdb[5] == 0xC0:
            self._entrega(self.inquiry[:cdb[4]])
        elif cdb[0] == 0xFD and cdb[1:6] == b"\x0fPLDS":
            self._pede_dados(cdb, cdb[8])
        elif cdb[0] == 0x55:
            self._pede_dados(cdb, cdb[8])
        elif cdb[0] == 0x5A:
            r = self.respostas.pop(cdb[2] & 0x3F, None)
            if r is None:
                self._erro()
            else:
                self._entrega(r[:cdb[8]])
        else:
            super()._executa(cdb)

    def _recebeu(self, cdb: bytes, d: bytes) -> None:
        from ..aes import cbc_cifra, cbc_decifra
        from ..slim import COMMADORE, GENUINE, JUNGLE, deriva_sessao, mac_auth, senha_unlock
        if cdb[0] == 0xFD and cdb[6] != 0x77 and not self.d5s and cdb[6] < 64 and cdb[6] % 8 == 0 \
                and self.flash is not None:
            # dump online: só funciona com o setor 0x3E000 na versão "online"
            setor = bytes(self.flash[0x3E000:0x3F000])
            if setor == b"\xff" * 0x1000:
                self._erro()
                return
            pos = (cdb[6] // 16) * 0x10000 + ((cdb[6] >> 3) & 1) * 0x8000
            self.dumps_online.append(setor)
            self._entrega(bytes(self.flash[pos:pos + 0x8000]))
            return
        if cdb[0] == 0xFD:
            self.destravado = (cdb[6] == (0 if self.d5s else 0x77)
                               and d == senha_unlock(self.inquiry[96:112], self.d5s))
            self.log.append(f"unlock {'ok' if self.destravado else 'RECUSADO'}")
            return
        pagina = d[8] & 0x3F
        if pagina in (0x21, 0x23, 0x24):
            a = cbc_decifra(JUNGLE, bytes(range(16)), d[10:26])
            b = cbc_decifra(JUNGLE, d[10:26], d[26:42])
            cmd = cbc_decifra(JUNGLE, d[26:42], d[42:58])
            if a != JUNGLE or b != bytes(16):
                return
            if d[8] & 0x3F == 0x24 or pagina == 0x24:
                dado = bytes(16)
                pagina = 0x21
            elif pagina == 0x21:
                area, sec, off = cmd[5], cmd[6], cmd[7]
                if area == 0 and sec >= 16 and self.flash is not None:
                    pos = 0x3E000 + (sec - 16) * 256 + off
                    dado = bytes(self.flash[pos:pos + 16])
                elif area == 0 and self.flash is not None:
                    pos = 0x2A000 + sec * 256 + off
                    dado = bytes(self.flash[pos:pos + 16])
                else:
                    fonte = self.setor if area == 0 else self.area3
                    dado = bytes(fonte[sec * 256 + off:sec * 256 + off + 16])
            else:
                i = cmd[14]
                dado = self.hashes[i] if i < len(self.hashes) else bytes(16)
            y = cbc_cifra(JUNGLE, bytes(16), dado)
            p1 = cbc_cifra(JUNGLE, b"\xff" * 16, y)
            r = bytearray(58)
            r[10:26] = cbc_cifra(JUNGLE, bytes(range(16)), JUNGLE)
            r[26:42] = cbc_cifra(JUNGLE, r[10:26], p1)
            r[42:58] = cbc_cifra(JUNGLE, r[26:42], bytes(16))
            self.respostas[pagina] = bytes(r)
        elif pagina in (0x3B, 0x28):
            iv = d[42:58]
            if pagina == 0x3B:
                ok = (cbc_decifra(self.chave, iv, d[10:26]) == JUNGLE
                      and cbc_decifra(self.chave, d[10:26], d[26:42]) == COMMADORE)
            else:
                sess = deriva_sessao(self.chave, iv)
                ok = (cbc_decifra(sess, iv, d[10:26]) == JUNGLE
                      and cbc_decifra(sess, d[10:26], d[26:42]) == COMMADORE
                      and deriva_sessao(sess, mac_auth(GENUINE, d[10:42])) == d[58:74])
            r = bytearray(58)
            if ok:
                r[10:26] = cbc_cifra(JUNGLE, iv, bytes(16))
                r[26:42] = cbc_cifra(JUNGLE, r[10:26], COMMADORE)
            self.respostas[pagina] = bytes(r)


# Mantido só para documentar quais registradores o simulador usa.
__all__ = ["LeitorSimulado", "CanalSimulado", "REG_DISPOSITIVO", "REG_LBA_BAIXO"]
