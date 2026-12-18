"""Comandos ATA/ATAPI em modo PIO, montados em cima de qualquer PortaATA.

É a mesma sequência que o JungleFlasher faz pelo PortIO: esperar o leitor
desocupar (BSY), escrever o task file, mandar o comando e mover os dados pelo
registrador de dados enquanto o leitor pedir (DRQ).
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from .transporte.base import (REG_COMANDO, REG_CONTADOR, REG_DISPOSITIVO, REG_ERRO, REG_FEATURES,
                              REG_LBA_ALTO, REG_LBA_BAIXO, REG_LBA_MEIO, ST_BSY, ST_DF, ST_DRQ, ST_ERR,
                              ErroTransporte, PortaATA)
from .util import texto, troca_pares


class ErroATA(Exception):
    def __init__(self, msg: str, status: int = 0, erro: int = 0) -> None:
        super().__init__(f"{msg} (status 0x{status:02X}, erro 0x{erro:02X})" if status else msg)
        self.status, self.erro = status, erro


class CanalATA:
    def __init__(self, porta: PortaATA, timeout: float = 5.0, dispositivo: int = 0xA0) -> None:
        self.p = porta
        self.timeout = timeout
        self.dispositivo = dispositivo

    # -- básicos ------------------------------------------------------------
    def status(self) -> int:
        return self.p.le_reg(REG_COMANDO) & 0xFF

    def espera(self, mascara: int, valor: int, timeout: float | None = None) -> int:
        limite = time.monotonic() + (self.timeout if timeout is None else timeout)
        while True:
            st = self.status()
            if st & mascara == valor:
                return st
            if time.monotonic() > limite:
                raise ErroATA("Tempo esgotado esperando o leitor", st)

    def comando(self, cmd: int, features: int = 0, contador: int = 0,
                lba_baixo: int = 0, lba_meio: int = 0, lba_alto: int = 0) -> int:
        self.espera(ST_BSY | ST_DRQ, 0)
        self.p.escreve_reg(REG_DISPOSITIVO, self.dispositivo)
        self.p.escreve_reg(REG_FEATURES, features)
        self.p.escreve_reg(REG_CONTADOR, contador)
        self.p.escreve_reg(REG_LBA_BAIXO, lba_baixo)
        self.p.escreve_reg(REG_LBA_MEIO, lba_meio)
        self.p.escreve_reg(REG_LBA_ALTO, lba_alto)
        self.p.escreve_reg(REG_COMANDO, cmd)
        time.sleep(0.001)
        st = self.espera(ST_BSY, 0)
        if st & (ST_ERR | ST_DF):
            raise ErroATA(f"Leitor recusou o comando 0x{cmd:02X}", st, self.p.le_reg(REG_ERRO))
        return st

    def le_pio(self, total: int, tam_bloco: int = 0) -> bytes:
        """Lê até `total` bytes. tam_bloco=0: o leitor informa (contador de bytes ATAPI)."""
        saida = bytearray()
        while len(saida) < total:
            st = self.espera(ST_BSY, 0)
            if not st & ST_DRQ:
                if st & ST_ERR:
                    raise ErroATA("Erro durante a leitura", st, self.p.le_reg(REG_ERRO))
                break
            n = tam_bloco or ((self.p.le_reg(REG_LBA_ALTO) << 8) | self.p.le_reg(REG_LBA_MEIO))
            n = min(n or 512, total - len(saida))
            while n:
                pedaco = min(64, n)
                saida += self.p.le_bloco(pedaco)
                n -= pedaco
        return bytes(saida)

    def escreve_pio(self, dados: bytes) -> None:
        enviado = 0
        while enviado < len(dados):
            st = self.espera(ST_BSY, 0)
            if not st & ST_DRQ:
                raise ErroATA("O leitor parou de pedir dados", st)
            pedaco = dados[enviado:enviado + 56]
            self.p.escreve_bloco(pedaco)
            enviado += len(pedaco)

    # -- ATAPI ---------------------------------------------------------------
    def pacote(self, cdb: bytes, tamanho_resposta: int = 0) -> bytes:
        cdb = cdb.ljust(12, b"\x00")
        bc = min(tamanho_resposta, 0xFFFE) if tamanho_resposta else 0
        self.espera(ST_BSY | ST_DRQ, 0)
        self.p.escreve_reg(REG_DISPOSITIVO, self.dispositivo)
        self.p.escreve_reg(REG_FEATURES, 0)
        self.p.escreve_reg(REG_CONTADOR, 0)
        self.p.escreve_reg(REG_LBA_MEIO, bc & 0xFF)
        self.p.escreve_reg(REG_LBA_ALTO, bc >> 8)
        self.p.escreve_reg(REG_COMANDO, 0xA0)
        st = self.espera(ST_BSY, 0)
        if st & ST_ERR:
            raise ErroATA("Leitor recusou o PACKET", st, self.p.le_reg(REG_ERRO))
        self.escreve_pio(cdb)
        if not tamanho_resposta:
            st = self.espera(ST_BSY, 0)
            if st & ST_ERR:
                raise ErroATA(f"Comando ATAPI 0x{cdb[0]:02X} falhou", st, self.p.le_reg(REG_ERRO))
            return b""
        time.sleep(0.005)
        return self.le_pio(tamanho_resposta)

    def pacote_saida(self, cdb: bytes, dados: bytes) -> None:
        """Pacote ATAPI que MANDA dados ao leitor (MODE SELECT, Slim Unlock)."""
        cdb = cdb.ljust(12, b"\x00")
        self.espera(ST_BSY | ST_DRQ, 0)
        self.p.escreve_reg(REG_DISPOSITIVO, self.dispositivo)
        self.p.escreve_reg(REG_FEATURES, 0)
        self.p.escreve_reg(REG_CONTADOR, 0)
        self.p.escreve_reg(REG_LBA_MEIO, 0x00)
        self.p.escreve_reg(REG_LBA_ALTO, 0x02)
        self.p.escreve_reg(REG_COMANDO, 0xA0)
        st = self.espera(ST_BSY, 0)
        if st & ST_ERR:
            raise ErroATA("Leitor recusou o PACKET", st, self.p.le_reg(REG_ERRO))
        self.escreve_pio(cdb)
        time.sleep(0.001)
        st = self.espera(ST_BSY, 0)
        if st & ST_ERR:
            raise ErroATA(f"Comando ATAPI 0x{cdb[0]:02X} recusado", st, self.p.le_reg(REG_ERRO))
        if dados and st & ST_DRQ:
            self.escreve_pio(dados)
        st = self.espera(ST_BSY, 0)
        if st & ST_ERR:
            raise ErroATA(f"Comando ATAPI 0x{cdb[0]:02X} falhou", st, self.p.le_reg(REG_ERRO))

    # -- comandos prontos ----------------------------------------------------
    def identify_packet(self) -> bytes:
        self.comando(0xA1)
        return self.le_pio(512, 512)

    def inquiry(self) -> bytes:
        # Byte de controle 0xC0 como no JungleFlasher: os leitores do Xbox 360 recusam
        # o INQUIRY comum (erro 0x54, ILLEGAL REQUEST). Confirmado num Hitachi DL10N.
        return self.pacote(bytes([0x12, 0, 0, 0, 96, 0xC0]), 0x200)[:96]


FAMILIAS = (
    ("DG-16D2S", "Lite-On DG-16D2S (Phat)"),
    ("DG-16D4S", "Lite-On DG-16D4S (Slim)"),
    ("DG-16D5S", "Lite-On DG-16D5S (Slim)"),
    ("VAD6038", "BenQ VAD6038 (Phat)"),
    ("TS-H943", "Samsung TS-H943 (Phat)"),
    ("GDR3120L", "Hitachi-LG GDR-3120L (Phat)"),
    ("DL10N", "Hitachi-LG DL10N (Slim)"),
)


@dataclass
class InfoLeitor:
    modelo: str
    firmware: str
    serial: str
    fabricante: str
    produto: str
    revisao: str
    familia: str
    identify: bytes
    inquiry: bytes

    def resumo(self) -> str:
        return (f"Família ...: {self.familia}\n"
                f"INQUIRY ...: {self.fabricante} {self.produto} {self.revisao}\n"
                f"IDENTIFY ..: {self.modelo} / fw {self.firmware}\n"
                f"Serial ....: {self.serial}")


def familia_por_modelo(modelo: str) -> str:
    for chave, nome in FAMILIAS:
        if chave in modelo:
            return nome
    return "Leitor não reconhecido como de Xbox 360"


def detecta(porta: PortaATA) -> InfoLeitor:
    """Assume o leitor pelo adaptador e lê IDENTIFY PACKET DEVICE e INQUIRY."""
    porta.assume_leitor()
    canal = CanalATA(porta)
    try:
        st = canal.status()
    except ErroTransporte:
        raise
    if st in (0x7F, 0xFF):
        raise ErroATA("Nenhum leitor respondendo: confira o cabo SATA e a alimentação do leitor", st)
    try:
        ident = canal.identify_packet()      # 0x00 é normal num leitor ATAPI recém-ligado
    except ErroATA:
        if st == 0x00:
            raise ErroATA("Nenhum leitor respondendo: confira o cabo SATA e a alimentação do leitor", st)
        raise
    inq = canal.inquiry()
    modelo = texto(troca_pares(ident[54:94]))
    produto = texto(inq[16:32])
    return InfoLeitor(
        modelo=modelo,
        firmware=texto(troca_pares(ident[46:54])),
        serial=texto(troca_pares(ident[20:40])),
        fabricante=texto(inq[8:16]),
        produto=produto,
        revisao=texto(inq[32:36]),
        familia=familia_por_modelo(modelo + " " + produto),
        identify=ident,
        inquiry=inq,
    )
