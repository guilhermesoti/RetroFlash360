"""Modo vendor dos leitores com chip MediaTek (Lite-On Phat DG-16D2S e BenQ VAD6038).

Leitura (intro, ID da flash, status SPI, dump de 256 KB, outro) confirmada no
X360USB PRO 2. Gravação (Lite-On Erase, destravar SPI, apagar, gravar, conferir)
segue a mesma sequência do JungleFlasher, com leitura de volta e comparação no fim.

Como funciona:
  intro: LBA baixo = 0x2A e comando 0x80. O leitor responde com status
         0x72 (flash SPI, Lite-On Phat) ou 0x73 (flash SPI, BenQ desbloqueado).
         Se responder outra coisa, desligue o leitor e ligue de novo (menos de 1 s)
         enquanto o programa repete a intro.
  vendor byte: endereço em LBA meio/alto, dado em LBA baixo, comando 1 (escrever)
         ou 0 (ler). Status volta ao valor de "pronto" (0x72/0x73).
  comando SPI: features/contador/LBA meio/LBA alto + comandos 4 e 5.
  dump: o X360USB PRO tem pacotes próprios (0x51 escreve bytes vendor, 0x52
         executa SPI, 0x53 lê uma página de 256 bytes em 5 pedaços).
  outro: comando 0x81 e pulso no registrador de controle (8).
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable

from .transporte.base import ErroTransporte, PortaATA

PRONTO_LITEON = 0x72
PRONTO_BENQ = 0x73

# Tabela de chips de flash (fabricante, dispositivo) -> (nome, tamanho)
CHIPS_FLASH = {
    (0xBF, 0x43): ("SST 25LF020/25VF020", 0x40000),
    (0xEF, 0x11): ("Winbond W25P20 / NEX NX25P20", 0x40000),
    (0x9D, 0x7D): ("PMC PM25LV020", 0x40000),
    (0xEF, 0x31): ("Winbond W25B20 / NEX NX25B20", 0x40000),
    (0x37, 0x11): ("AMIC A25L20P", 0x40000),
    (0xC2, 0x11): ("MXIC MX25L2005", 0x40000),
    (0x10, 0x00): ("Spansion S25FL002D", 0x40000),
}


class ErroVendor(Exception):
    pass


@dataclass
class InfoFlash:
    status_intro: int
    fabricante: int
    dispositivo: int
    nome: str
    status_spi: int | None = None

    @property
    def conhecida(self) -> bool:
        return (self.fabricante, self.dispositivo) in CHIPS_FLASH

    def resumo(self) -> str:
        trava = ""
        if self.status_spi is not None:
            trava = f"  status SPI 0x{self.status_spi:02X}" + (" (TRAVADA)" if self.status_spi & 0x8C == 0x8C else "")
        return (f"Modo vendor: status 0x{self.status_intro:02X}\n"
                f"Flash: {self.nome} (0x{self.fabricante:02X} 0x{self.dispositivo:02X}){trava}")


Progresso = Callable[[int, int], None]


class MTK:
    """Procedimentos MTK sobre um X360USB PRO (ou adaptador compatível)."""

    def __init__(self, porta: PortaATA, dispositivo: int = 0xA0, voltas: int = 0x200) -> None:
        if not hasattr(porta, "pacote_bruto"):
            raise ErroVendor("Este adaptador não tem os comandos de leitura rápida do X360USB PRO.")
        self.p = porta
        self.dev = dispositivo
        self.voltas = voltas
        self.pronto = PRONTO_LITEON

    # -- registradores -------------------------------------------------------
    def _espera_pronto(self, voltas: int | None = None) -> bool:
        for _ in range((voltas or self.voltas) + 1):
            if self.p.le_reg(7) & 0xFF == self.pronto:
                return True
        return False

    def escreve_vendor(self, endereco: int, dado: int) -> None:
        self.p.escreve_reg(6, self.dev)
        self.p.escreve_reg(4, endereco & 0xFF)
        self.p.escreve_reg(5, (endereco >> 8) & 0xFF)
        self.p.escreve_reg(3, dado & 0xFF)
        self.p.escreve_reg(7, 1)
        self.p.escreve_reg(6, self.dev)
        if not self._espera_pronto():
            raise ErroVendor(f"Leitor não confirmou escrita vendor em 0x{endereco:04X}.")

    def le_vendor(self, endereco: int) -> int:
        self.p.escreve_reg(6, self.dev)
        self.p.escreve_reg(4, endereco & 0xFF)
        self.p.escreve_reg(5, (endereco >> 8) & 0xFF)
        self.p.escreve_reg(7, 0)
        self.p.escreve_reg(6, self.dev)
        if not self._espera_pronto():
            raise ErroVendor(f"Leitor não respondeu leitura vendor em 0x{endereco:04X}.")
        return self.p.le_reg(3) & 0xFF

    def executa_spi(self, features: int, contador: int, meio: int, alto: int) -> None:
        self.p.escreve_reg(6, self.dev)
        self.p.escreve_reg(1, features)
        self.p.escreve_reg(2, contador)
        self.p.escreve_reg(3, 0)
        self.p.escreve_reg(4, meio)
        self.p.escreve_reg(5, alto)
        self.p.escreve_reg(7, 4)
        self.p.escreve_reg(6, self.dev)
        if not self._espera_pronto(0x50000):
            raise ErroVendor("Comando SPI não terminou (etapa 1).")
        self.p.escreve_reg(6, self.dev)
        self.p.escreve_reg(7, 5)
        if not self._espera_pronto():
            raise ErroVendor("Comando SPI não terminou (etapa 2).")

    # -- intro / outro -------------------------------------------------------
    def intro(self) -> int:
        self.p.escreve_reg(3, 0x2A)
        self.p.escreve_reg(7, 0x80)
        time.sleep(0.002)
        st = self.p.le_reg(7) & 0xFF
        time.sleep(0.001)
        return st

    def intro_com_espera(self, segundos: float = 60.0, aviso: Callable[[str], None] | None = None) -> int:
        """Repete a intro até o leitor entrar no modo vendor (0x72 ou 0x73)."""
        st = self.intro()
        if st in (PRONTO_LITEON, PRONTO_BENQ):
            self.pronto = st
            return st
        if aviso:
            aviso(f"Status 0x{st:02X}. Desligue e ligue o leitor (em menos de 1 s); "
                  "estou repetindo a intro...")
        limite = time.monotonic() + segundos
        while time.monotonic() < limite:
            time.sleep(0.25)
            st = self.intro()
            if st in (PRONTO_LITEON, PRONTO_BENQ):
                self.pronto = st
                return st
        raise ErroVendor(f"O leitor não entrou no modo vendor (último status 0x{st:02X}).")

    def intro_com_ck3i(self, ck3i, tentativas: int = 3, aviso: Callable[[str], None] | None = None) -> int:
        """Desliga e liga o drive pelo CK3i e manda a intro no instante em que ele fica pronto.

        É o jeito que funcionou na LTU2 azul (controlador de Phat): ela só aceita a intro como
        primeiro comando depois de ligar (~130 ms). A chave do PRO2 tem de estar em "CK3".
        """
        ck3i.habilita()
        for n in range(1, tentativas + 1):
            ck3i.desliga()
            time.sleep(2.5)
            if self.p.le_reg(7) & 0xFF != 0x80:
                raise ErroVendor("O CK3i não desligou o drive. Coloque a chave de energia do PRO2 em 'CK3'.")
            ck3i.liga()
            t0 = time.monotonic()
            while self.p.le_reg(7) & 0xFF == 0x80:
                if time.monotonic() - t0 > 5:
                    raise ErroVendor("O drive não terminou de ligar (status 0x80 por 5 s).")
            fim = time.monotonic() + 1.5
            while time.monotonic() < fim:
                st = self.intro()
                if st in (PRONTO_LITEON, PRONTO_BENQ):
                    self.pronto = st
                    return st
            if aviso:
                aviso(f"Intro com CK3i: tentativa {n} sem resposta 0x72, religando...")
        raise ErroVendor("O drive não entrou no modo vendor nem religando pelo CK3i.")

    def outro(self) -> int:
        self.p.escreve_reg(7, 0x81)
        self.p.escreve_reg(8, 4)
        time.sleep(0.001)
        self.p.escreve_reg(8, 0)
        time.sleep(0.1)
        st = self.p.le_reg(7) & 0xFF
        time.sleep(0.35)
        return st

    # -- flash ---------------------------------------------------------------
    def id_flash(self) -> InfoFlash:
        if self.pronto == PRONTO_LITEON:
            base, spi = 0x8800, (4, 0, 2, 0)
        else:
            base, spi = 0x0000, (1, 0, 3, 0)
        for i, v in enumerate((0x90, 0, 0, 0)):
            self.escreve_vendor(base + i, v)
        self.executa_spi(*spi)
        time.sleep(0.2)
        fab = self.le_vendor(base + 4)
        disp = self.le_vendor(base + 5)
        nome = CHIPS_FLASH.get((fab, disp), ("desconhecida", 0))[0]
        info = InfoFlash(self.pronto, fab, disp, nome)
        if self.pronto == PRONTO_LITEON:
            info.status_spi = self.status_spi()
        return info

    def status_spi(self) -> int:
        # O JungleFlasher lê o status no endereço vendor 1 (não 0x8801).
        self.escreve_vendor(0x8800, 0x05)
        self.executa_spi(1, 0, 1, 0)
        return self.le_vendor(0x0001)

    def _espera_status_spi(self, valor: int, segundos: float = 30.0) -> None:
        limite = time.monotonic() + segundos
        while time.monotonic() < limite:
            if self.status_spi() == valor:
                return
        raise ErroVendor(f"A flash não chegou ao status 0x{valor:02X} a tempo.")

    def destrava_spi(self) -> int:
        """Zera o registrador de status da flash (tira a proteção 0x8C)."""
        self.escreve_vendor(0x8800, 0x06)
        self.executa_spi(1, 0, 0, 0)
        self.escreve_vendor(0x8800, 0x01)
        self.escreve_vendor(0x8801, 0x00)
        self.executa_spi(2, 0, 0, 0)
        time.sleep(0.5)
        return self.status_spi()

    def trava_spi(self) -> int:
        self.escreve_vendor(0x8800, 0x06)
        self.executa_spi(1, 0, 0, 0)
        self.escreve_vendor(0x8800, 0x01)
        self.escreve_vendor(0x8801, 0x8C)
        self.executa_spi(2, 0, 0, 0)
        time.sleep(0.5)
        return self.status_spi()

    def apaga_flash(self, fabricante: int) -> None:
        """Apaga a flash inteira (write enable + chip erase)."""
        if self.pronto != PRONTO_LITEON:
            raise ErroVendor("Apagar pelo modo 0x73 (BenQ) ainda não está liberado.")
        self.escreve_vendor(0x8800, 0x06)
        self.executa_spi(1, 0, 0, 0)
        self._espera_status_spi(0x02, 10)
        cmd = {0xBF: 0x60, 0x1F: 0x62}.get(fabricante, 0xC7)
        self.escreve_vendor(0x8800, cmd)
        self.executa_spi(1, 0, 0, 0)
        self._espera_status_spi(0x00, 60)

    def le_pagina(self, banco: int, pagina: int) -> bytes:
        spi = (4, 0, 0, 1) if self.pronto == PRONTO_LITEON else (0, 4, 1, 0)
        self._escreve_bytes_vendor_usb(0, bytes([3, banco, pagina, 0]))
        self._executa_spi_usb(*spi)
        return self._le_pagina_usb()

    def confere_apagado(self) -> None:
        """Lê páginas espalhadas pelos 4 bancos: depois do erase têm de estar todas em 0xFF."""
        for banco in range(4):
            for pagina in (0x00, 0x37, 0x80, 0xC9, 0xFF):
                if self.le_pagina(banco, pagina) != b"\xff" * 256:
                    raise ErroVendor(f"O apagar não funcionou (banco {banco}, página 0x{pagina:02X} não está "
                                     "vazia). Nada foi gravado.")

    def _grava_pagina_usb(self, banco: int, pagina: int, dados: bytes) -> None:
        pac = bytes([0x54, self.pronto, 2, banco, pagina, 0]) + dados
        for _ in range(8):
            r = self.p.pacote_bruto(pac, 2)
            if len(r) >= 2 and r[0] == 0x54 and r[1] == self.pronto:
                return
        raise ErroVendor(f"Falha gravando banco {banco} página {pagina}.")

    def grava_flash(self, img: bytes, progresso: Progresso | None = None) -> None:
        if len(img) != 0x40000:
            raise ErroVendor("A imagem para gravar precisa ter 256 KB.")
        total = 4 * 256
        for banco in range(4):
            for pagina in range(256):
                pos = banco * 0x10000 + pagina * 0x100
                self._grava_pagina_usb(banco, pagina, img[pos:pos + 0x100])
                if progresso:
                    progresso(banco * 256 + pagina + 1, total)

    def liteon_erase(self, aviso: Callable[[str], None] | None = None, segundos: float = 15.0) -> int:
        """O "Lite-On Erase" do JungleFlasher: libera um Lite-On Phat stock para gravação.

        ATENÇÃO: apaga o firmware do leitor. Só use com a chave já guardada (Source).
        Depois do comando, desligue e ligue o leitor uma vez, rápido.
        """
        self.p.escreve_reg(6, self.dev)
        time.sleep(0.5)
        self.p.escreve_reg(6, self.dev)
        self.p.escreve_reg(3, 0x2E)
        self.p.escreve_reg(7, 0x80)
        if aviso:
            aviso("Lite-On Erase enviado. DESLIGUE e LIGUE o leitor uma vez, rápido.")
        time.sleep(3)
        st = self.p.le_reg(7) & 0xFF
        limite = time.monotonic() + segundos
        while st not in (0x72, 0xF2):
            if time.monotonic() > limite:
                raise ErroVendor(f"O leitor não voltou depois do Lite-On Erase (status 0x{st:02X}).")
            self.p.escreve_reg(6, self.dev)
            time.sleep(0.5)
            self.p.escreve_reg(3, 0x2E)
            self.p.escreve_reg(7, 0x80)
            st = self.p.le_reg(7) & 0xFF
        time.sleep(0.25)
        self.outro()
        time.sleep(0.25)
        self.pronto = PRONTO_LITEON
        return self.intro()

    # -- leitura rápida pelos pacotes do X360USB PRO ---------------------------
    def _escreve_bytes_vendor_usb(self, endereco: int, dados: bytes) -> None:
        pac = bytes([0x51, self.pronto, 0, len(dados), endereco & 0xFF, endereco >> 8]) + dados
        for _ in range(8):
            r = self.p.pacote_bruto(pac, 6)
            if len(r) >= 3 and r[0] == 0x51 and r[2] == self.pronto:
                return
        raise ErroVendor("Adaptador não confirmou a escrita vendor (0x51).")

    def _executa_spi_usb(self, features: int, contador: int, meio: int, alto: int) -> None:
        pac = bytes([0x52, self.pronto, 0, features, contador, meio, alto])
        for _ in range(8):
            r = self.p.pacote_bruto(pac, 7)
            if len(r) >= 3 and r[0] == 0x52 and r[2] == self.pronto:
                return
        raise ErroVendor("Adaptador não confirmou o comando SPI (0x52).")

    def _le_pagina_usb(self) -> bytes:
        pac = bytes([0x53, self.pronto, 0, 0, 0, 0])
        for _ in range(8):
            r = self.p.pacote_bruto(pac, 286)
            if len(r) == 286 and all(r[i] == self.pronto for i in (2, 66, 130, 194, 258)):
                return r[6:64] + r[70:128] + r[134:192] + r[198:256] + r[262:286]
        raise ErroVendor("Página da flash veio com erro 8 vezes seguidas (0x53).")

    def le_flash(self, progresso: Progresso | None = None) -> bytes:
        """Lê os 256 KB da flash (4 bancos x 256 páginas de 256 bytes)."""
        if self.pronto == PRONTO_LITEON:
            spi = (4, 0, 0, 1)
        else:
            spi = (0, 4, 1, 0)
        img = bytearray(0x40000)
        total = 4 * 256
        for banco in range(4):
            for pagina in range(256):
                self._escreve_bytes_vendor_usb(0, bytes([3, banco, pagina, 0]))
                self._executa_spi_usb(*spi)
                pos = banco * 0x10000 + pagina * 0x100
                img[pos:pos + 0x100] = self._le_pagina_usb()
                if progresso:
                    progresso(banco * 256 + pagina + 1, total)
        return bytes(img)


def _entra(m: "MTK", ck3i, aviso) -> None:
    """Entra no modo vendor. Primeiro tenta a intro direta; se o drive recusar e houver CK3i,
    religa pelo CK3i e pega a janela da partida; sem CK3i, pede o desliga/liga manual."""
    st = m.intro()
    if st in (PRONTO_LITEON, PRONTO_BENQ):
        m.pronto = st
        return
    if ck3i is not None:
        if aviso:
            aviso(f"Intro recusada (0x{st:02X}): religando o drive pelo CK3i...")
        m.intro_com_ck3i(ck3i, aviso=aviso)
    else:
        m.intro_com_espera(aviso=aviso)


def grava_seguro(porta: PortaATA, img: bytes, progresso: Progresso | None = None,
                 aviso: Callable[[str], None] | None = None, liteon_erase: bool = False,
                 ck3i=None) -> InfoFlash:
    """[Lite-On Erase] + intro + destrava + apaga + grava + lê de volta e compara + trava + outro."""
    porta.assume_leitor()
    m = MTK(porta)
    if liteon_erase:
        m.liteon_erase(aviso)
    else:
        _entra(m, ck3i, aviso)
    try:
        info = m.id_flash()
        if not info.conhecida:
            raise ErroVendor(f"Chip de flash desconhecido ({info.fabricante:02X} {info.dispositivo:02X}); "
                             "gravação cancelada.")
        if info.status_spi:
            if aviso:
                aviso(f"Flash protegida (status 0x{info.status_spi:02X}): destravando...")
            if m.destrava_spi() != 0:
                raise ErroVendor("Não consegui destravar a flash. Faça o Lite-On Erase primeiro.")
        if aviso:
            aviso("Apagando a flash...")
        m.apaga_flash(info.fabricante)
        m.confere_apagado()
        if aviso:
            aviso("Flash apagada e conferida (0xFF). Gravando...")
        m.grava_flash(img, progresso)
        if aviso:
            aviso("Conferindo (lendo de volta)...")
        lido = m.le_flash(progresso)
        if lido != img:
            dif = sum(a != b for a, b in zip(lido, img))
            raise ErroVendor(f"CONFERÊNCIA FALHOU: {dif} bytes diferentes. Não desligue: grave de novo.")
        if info.status_spi:          # só trava de novo se a flash veio travada (LTU2 vem 0x00)
            m.trava_spi()
        return info
    finally:
        try:
            m.outro()
        except (ErroTransporte, ErroVendor):
            pass


def dump_seguro(porta: PortaATA, progresso: Progresso | None = None,
                aviso: Callable[[str], None] | None = None, leituras: int = 2,
                ck3i=None) -> tuple[bytes, InfoFlash]:
    """Intro + ID + N leituras comparadas + outro. Só devolve se as leituras forem idênticas."""
    porta.assume_leitor()
    m = MTK(porta)
    _entra(m, ck3i, aviso)
    try:
        info = m.id_flash()
        if not info.conhecida:
            raise ErroVendor(f"Chip de flash desconhecido ({info.fabricante:02X} {info.dispositivo:02X}); "
                             "dump cancelado por segurança.")
        imagens = []
        for n in range(leituras):
            if aviso:
                aviso(f"Leitura {n + 1} de {leituras}...")
            imagens.append(m.le_flash(progresso))
        if any(i != imagens[0] for i in imagens[1:]):
            raise ErroVendor("As leituras deram resultados diferentes: confira cabo/fonte e leia de novo.")
        return imagens[0], info
    finally:
        try:
            m.outro()
        except (ErroTransporte, ErroVendor):
            pass
