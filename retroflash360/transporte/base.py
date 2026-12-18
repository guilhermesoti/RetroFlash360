"""O que o resto do programa espera de qualquer adaptador.

Todo acesso ao leitor é feito no nível dos registradores ATA (o "PortIO" do
JungleFlasher): ler e escrever os 8 registradores e mover blocos pelo registrador
de dados. Quem fala com o leitor de verdade é o adaptador:

  - X360USB PRO / Bad Ass (Xecuter)        -> transporte/x360usb.py
  - Adaptador RetroFlash (RP2040 + ponte IDE-SATA, etapa 3): mesmo protocolo do
    X360USB PRO, então usa a mesma classe
  - Simulador (testes sem hardware)        -> transporte/simulado.py
"""

from __future__ import annotations

from abc import ABC, abstractmethod

# Registradores ATA (numeração do X360USB PRO = offset na porta 0x1F0)
REG_DADOS = 0
REG_ERRO = REG_FEATURES = 1
REG_CONTADOR = 2
REG_LBA_BAIXO = 3
REG_LBA_MEIO = 4
REG_LBA_ALTO = 5
REG_DISPOSITIVO = 6
REG_STATUS = REG_COMANDO = 7

ST_BSY, ST_DRDY, ST_DF, ST_DRQ, ST_ERR = 0x80, 0x40, 0x20, 0x08, 0x01


class ErroTransporte(Exception):
    pass


class PortaATA(ABC):
    """Interface mínima de um adaptador de registradores ATA."""

    nome = "adaptador"

    @abstractmethod
    def le_reg(self, reg: int) -> int: ...

    @abstractmethod
    def escreve_reg(self, reg: int, valor: int) -> None: ...

    @abstractmethod
    def le_bloco(self, n: int) -> bytes:
        """Lê n bytes (até 64) do registrador de dados."""

    @abstractmethod
    def escreve_bloco(self, dados: bytes) -> None:
        """Escreve até 62 bytes no registrador de dados."""

    def assume_leitor(self) -> None:
        """Tira o leitor do Windows e passa para o modo registrador (se o adaptador tiver isso)."""

    def devolve_leitor(self) -> None:
        """Devolve o leitor ao Windows (se o adaptador tiver isso)."""

    def fecha(self) -> None:
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.fecha()
