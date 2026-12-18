"""Xecuter CK3i: liga/desliga a energia do leitor e abre/fecha a bandeja (chip PL2303, USB 11D4:8339).

São os mesmos comandos que o JungleFlasher mandava pelo driver da Prolific (pinos GPIO do PL2303):
  registrador 1, bit 0x20 -> habilita a saída GP1;  bit 0x80 -> bandeja
  registrador 0x0D        -> GP0/GP1 (bit 1 ligado = leitor DESLIGADO)

Confirmado no X360USB PRO2 (que tem o CK3i embutido): a chave de energia do drive
precisa estar na posição "CK3". Com a saída habilitada, pinos 2 = drive desligado
(LED laranja) e pinos 0 = drive ligado (LED verde).
  leitura 0x8D8D          -> estado atual dos pinos
No Windows o CK3i precisa do driver WinUSB (Zadig, 11D4 8339), como o X360USB PRO.
"""

from __future__ import annotations

import time

from .base import ErroTransporte

VID, PID = 0x11D4, 0x8339


class CK3i:
    def __init__(self, dispositivo=None) -> None:
        if dispositivo is None:
            try:
                import usb.core
            except ImportError as e:  # pragma: no cover
                raise ErroTransporte("Falta o pacote pyusb.") from e
            backend = None
            try:
                import libusb_package
                backend = libusb_package.get_libusb1_backend()
            except ImportError:
                pass
            dispositivo = usb.core.find(idVendor=VID, idProduct=PID, backend=backend)
            if dispositivo is None:
                raise ErroTransporte("CK3i não encontrado (USB 11D4:8339).")
        self.d = dispositivo

    # -- registradores do PL2303 ------------------------------------------------
    def _le(self, valor: int, n: int = 1) -> int:
        try:
            r = self.d.ctrl_transfer(0xC0, 0x01, valor, 0, n, 2000)
        except Exception as e:  # noqa: BLE001
            raise ErroTransporte(f"CK3i não respondeu ({e}). No Ubuntu: regra udev; no Windows: WinUSB.") from e
        if len(r) < 1:
            raise ErroTransporte("CK3i respondeu vazio.")
        return r[0]

    def _escreve(self, valor: int, indice: int) -> None:
        try:
            self.d.ctrl_transfer(0x40, 0x01, valor, indice, None, 2000)
        except Exception as e:  # noqa: BLE001
            raise ErroTransporte(f"CK3i não aceitou o comando ({e}).") from e

    def _bit_reg1(self, mascara: int, ligado: bool) -> None:
        r = self._le(0x0081)
        self._escreve(0x0001, (r | mascara) if ligado else (r & ~mascara & 0xFF))

    def _pinos(self) -> int:
        return self._le(0x8D8D, 2) & 3

    # -- funções do kit ---------------------------------------------------------
    def habilita(self) -> None:
        """Como o "Enable CK3i" do JungleFlasher: assume a energia do drive e deixa ligado."""
        self._bit_reg1(0x20, True)
        self._escreve(0x000D, 0)

    def solta(self) -> None:
        """Devolve o controle (estado de fábrica)."""
        self._bit_reg1(0x20, False)
        self._escreve(0x000D, 3)

    def liga(self) -> None:
        self._escreve(0x000D, self._pinos() & 1)

    def desliga(self) -> None:
        self._escreve(0x000D, self._pinos() | 2)

    def ciclo(self, desligado_s: float = 2.5) -> None:
        self.desliga()
        time.sleep(desligado_s)
        self.liga()

    def abre_bandeja(self) -> None:
        self._bit_reg1(0x80, True)

    def fecha_bandeja(self) -> None:
        self._bit_reg1(0x80, False)

    @property
    def ligado(self) -> bool:
        return not self._pinos() & 2

    def fecha(self) -> None:
        try:
            import usb.util
            usb.util.dispose_resources(self.d)
        except Exception:  # noqa: BLE001
            pass


class CK3iSimulado:
    """PL2303 de mentira para os testes: registra o que foi feito."""

    def __init__(self, leitor=None) -> None:
        self.reg1, self.pinos, self.leitor, self.eventos = 0, 3, leitor, []

    def ctrl_transfer(self, tipo, req, valor, indice, n, timeout=None):
        if tipo == 0xC0:
            return [self.reg1] if valor == 0x0081 else [self.pinos]
        if valor == 0x0001:
            self.reg1 = indice
        elif valor == 0x000D:
            antes, self.pinos = self.pinos, indice & 3
            if not self.reg1 & 0x20:
                return None          # saída não habilitada: quem manda é a chave do PRO2
            if antes & 2 and not self.pinos & 2:
                self.eventos.append("liga")
                if self.leitor is not None and hasattr(self.leitor, "ligou"):
                    self.leitor.ligou()
            elif not antes & 2 and self.pinos & 2:
                self.eventos.append("desliga")
                if self.leitor is not None and hasattr(self.leitor, "desligou"):
                    self.leitor.desligou()
        return None
