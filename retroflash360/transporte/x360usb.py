"""Xecuter X360USB PRO (e Bad Ass) pelo driver WinUSB, sem PortIO e sem libusb0.

Protocolo (pacotes bulk de até 64 bytes no endpoint 0x01, resposta no 0x81; o
primeiro byte é o comando e a resposta repete o comando):

  0x20+reg              -> [eco, valor_baixo, valor_alto]   ler registrador
  0x10+reg, lo, hi      -> [eco]                             escrever registrador
  0x40, n               -> n bytes                           ler bloco do reg. de dados
  0x41, n, dados...     -> 2 bytes                           escrever bloco (n <= 62)
  0x01                  -> [0x01]                            devolver o leitor ao PC/Windows
  0x02                  -> [0x02]                            assumir o leitor (modo registrador)

No Windows 11: troque o driver do "X360USB PRO 64" (USB 11D4:8333) para WinUSB
com o Zadig. O pyusb usa a libusb-1.0, que já vem no pacote `libusb-package`.
"""

from __future__ import annotations

from .base import ErroTransporte, PortaATA

VID_XECUTER = 0x11D4
PID_X360USB_PRO = 0x8333
PID_X360USB_BADASS = 0x8337


class CanalUSB:
    """O mínimo de USB que o protocolo precisa (permite trocar por um simulador)."""

    def escreve(self, pacote: bytes) -> None:
        raise NotImplementedError

    def le(self, n: int) -> bytes:
        raise NotImplementedError

    def fecha(self) -> None:
        pass


class CanalPyUSB(CanalUSB):
    def __init__(self, pid: int | None = None, timeout_ms: int = 3000) -> None:
        try:
            import usb.core
            import usb.util
        except ImportError as e:  # pragma: no cover
            raise ErroTransporte("Falta o pacote pyusb (pip install pyusb libusb-package).") from e
        backend = None
        try:  # no Windows, a libusb-1.0.dll vem do libusb-package
            import libusb_package
            backend = libusb_package.get_libusb1_backend()
        except ImportError:
            pass
        pids = [pid] if pid else [PID_X360USB_PRO, PID_X360USB_BADASS]
        dev = None
        for p in pids:
            dev = usb.core.find(idVendor=VID_XECUTER, idProduct=p, backend=backend)
            if dev is not None:
                break
        if dev is None:
            raise ErroTransporte(
                "X360USB PRO não encontrado. Confira o cabo e se o driver dele é WinUSB (Zadig, "
                "dispositivo 11D4:8333). No Ubuntu: regra udev (veja o README).")
        try:  # Linux: solta o driver do kernel, se algum tiver pego a interface
            if dev.is_kernel_driver_active(0):
                dev.detach_kernel_driver(0)
        except (NotImplementedError, usb.core.USBError):
            pass
        try:
            dev.set_configuration(1)
        except usb.core.USBError:
            pass  # já configurado
        usb.util.claim_interface(dev, 0)
        self._dev, self._util, self._timeout = dev, usb.util, timeout_ms

    def escreve(self, pacote: bytes) -> None:
        try:
            n = self._dev.write(0x01, pacote, self._timeout)
        except Exception as e:  # noqa: BLE001
            raise ErroTransporte(f"Falha USB ao enviar ({e}). Adaptador desconectado?") from e
        if n != len(pacote):
            raise ErroTransporte("Pacote USB incompleto.")

    def le(self, n: int) -> bytes:
        try:
            return bytes(self._dev.read(0x81, max(64, n), self._timeout))
        except Exception as e:  # noqa: BLE001
            raise ErroTransporte(f"O adaptador não respondeu ({e}).") from e

    def fecha(self) -> None:
        self._util.release_interface(self._dev, 0)
        self._util.dispose_resources(self._dev)


class X360USBPro(PortaATA):
    nome = "X360USB PRO"

    def __init__(self, canal: CanalUSB | None = None) -> None:
        self._c = canal or CanalPyUSB()

    def _troca(self, pacote: bytes, n_resposta: int) -> bytes:
        self._c.escreve(pacote)
        if not n_resposta:
            return b""
        r = self._c.le(n_resposta)
        if len(r) < n_resposta:
            raise ErroTransporte(f"Resposta curta do adaptador ({len(r)} de {n_resposta} bytes).")
        return r[:n_resposta]

    def _comando(self, c: int) -> None:
        r = self._troca(bytes([c]), 1)
        if r[0] != c:
            raise ErroTransporte(f"Adaptador não confirmou o comando 0x{c:02X}.")

    def le_reg(self, reg: int) -> int:
        r = self._troca(bytes([0x20 + reg]), 3)
        if r[0] != 0x20 + reg:
            raise ErroTransporte("Eco errado ao ler registrador.")
        return r[1] if reg else r[1] | (r[2] << 8)

    def escreve_reg(self, reg: int, valor: int) -> None:
        self._troca(bytes([0x10 + reg, valor & 0xFF, (valor >> 8) & 0xFF]), 1)

    def le_bloco(self, n: int) -> bytes:
        if not 0 < n <= 64:
            raise ValueError("bloco de 1 a 64 bytes")
        return self._troca(bytes([0x40, n]), n)

    def escreve_bloco(self, dados: bytes) -> None:
        if not 0 < len(dados) <= 62:
            raise ValueError("bloco de 1 a 62 bytes")
        self._troca(bytes([0x41, len(dados)]) + dados, 2)

    def pacote_bruto(self, pacote: bytes, n_resposta: int) -> bytes:
        """Pacote livre (comandos 0x50-0x5x e 0x6x do X360USB PRO para o modo vendor)."""
        self._c.escreve(pacote)
        return self._c.le(n_resposta)[:n_resposta] if n_resposta else b""

    def assume_leitor(self) -> None:
        self._comando(0x02)

    def devolve_leitor(self) -> None:
        self._comando(0x01)

    def fecha(self) -> None:
        self._c.fecha()
