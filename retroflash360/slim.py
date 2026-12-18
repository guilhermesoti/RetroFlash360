"""Lite-On Slim (DG-16D4S e DG-16D5S): SlimKey, setor de chave criptografado e Spoof.

SlimKey é a extração da chave de um Slim STOCK sem ler a flash (que nos Slim fica
travada contra gravação e, nos 0225/0401/1071, também tem o setor de chave
criptografado). É o mesmo procedimento do JungleFlasher 0.1.9x ("Thanks C4eva"):

  1. INQUIRY (116 bytes) e IDENTIFY do drive;
  2. Unlock: pacote ATAPI FD 0F 'PLDS' com uma senha de 16 bytes que é o AES do
     código de barras do drive (INQUIRY bytes 96..111) — o drive libera os
     comandos de fábrica;
  3. Intro vendor (LBA baixo 0xD9, comando 0x89 → status 0x72), lê o bloco de
     chave pelo pacote 0x94 do X360USB PRO (chave = byte XOR posição) e sai com
     o outro (0xF0, depois 0x08);
  4. Confere a chave no próprio drive (MODE SELECT/SENSE página 0x3B no D4S,
     0x28 com chave de sessão no D5S);
  5. Pelo canal seguro (MODE SELECT/SENSE página 0x21, blocos AES), lê o setor de
     chave (4 KB) e o bloco de serial; confere que a chave sai do setor;
  6. Lê os 4 "hashes" do firmware (página 0x23) para marcar o grupo do firmware;
  7. Monta o Dummy.bin (256 KB) + Key.bin, Inquiry.bin, Identify.bin, Serial.bin.

Nada disso grava na flash do drive. Com o Dummy, o Spoof num firmware D4S stock
(placa desbloqueada) copia o setor de chave, o serial e as marcas.

As constantes são as do JungleFlasher (decompilação). Tudo foi conferido com o
Dummy.bin real de um DG-16D4S 0225 da pasta do usuário: o setor criptografado
devolve a mesma chave do Key.bin.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from typing import Callable

from .aes import cbc_cifra, cbc_decifra, xor
from .util import TAMANHO_FIRMWARE, hexa, texto

# ---------------------------------------------------------------------------
# Constantes do JungleFlasher

CHAVE_UNLOCK_D4S = bytes.fromhex("dcaf0bc0fb2cf603830d0a96c5a53ed9")
CHAVE_UNLOCK_D5S = bytes.fromhex("f7b3ccd6e821cec570fcaa862d2f6507")
IV_UNLOCK = bytes(range(16, 32))
JUNGLE = b"Jungle Flasher \x00"
IV_SEGURO = bytes(range(16))
COMMADORE = b"Commadore 4 ever"
GENUINE = b"GENUINE XBOX ODD"
NOME_DUMMY = b"SlimKey Extract ".ljust(32, b"\x00")

# Segredo do setor de chave de cada revisão D4S criptografada.
SEGREDOS = {
    "0225": bytes.fromhex("c3dc125b6e55b7382bcef1be1336441e"),
    "0401": bytes.fromhex("11b16105fc2a4320ca81b84fb55cea7a"),
    "1071": bytes.fromhex("ed5898345105595bb1e3dfe60fe5ac1c"),
}
REVISOES_CRIPTOGRAFADAS = tuple(SEGREDOS)
REVISOES_ESPALHADAS = ("9504", "0272")

# MD5 dos 256 bytes em 0x14000 de cada firmware D4S stock (assinaturas do JungleFlasher).
D4S_POR_ASSINATURA = {
    "ae22a47ddddd9bf3554236007f50cf9c": "9504",
    "b05de11497eba166073812905f3619aa": "0225",
    "d63958f5f98f83eb456d12e011536dd0": "0401",
    "23ce4f8971f502afd6fc250da1c6404e": "0272",
    "f878916a58d3c7c9687ccf4171c896f3": "1071",
}

SETOR_CHAVE_D4S = 0x2A000
SERIAL_D4S = 0x1FF00
POSICOES_CHAVE = (0x138, 0xAEC, 0x742, 0x680, 0xECD, 0xB34, 0x83F, 0x725,
                  0x52A, 0x201, 0x9DF, 0x023, 0x4A0, 0x59A, 0x3FE, 0xF49)

# Hashes (MODE SENSE página 0x23, índices 0..3) que o drive devolve, por grupo de firmware.
_H = {k: bytes.fromhex(v) for k, v in {
    "A0": "EFB4860E33BA2858633455734FAD1893", "A1": "E98F819F8B1C84838FE1C22C31496BB9",
    "A2": "7027A6000545521D0A7EF33B058ABB7F", "A3": "B24106370CF1CA6BA844EB0B277928F6",
    "B0": "24D5A5EFFB405783FC3C2349A7B2B90C", "B1": "32870EDD902FDD03E28E118AB74B85FB",
    "B2": "EBB2895E879342531D15A5377FD46850", "B3": "53D6F9ABF1723F33407DB0D3AA0B0531",
    "C0": "3445B1D6E394E940C6E4D4FDDB495414", "C1": "AD5DD5AF243EB3B28B6EFC6FD24BBF70",
    "C2": "E5C76BF1230EDA3B52E1F8048AB03E70", "C3": "C3956165309099FC915327CCE381F06B",
    "C4": "E77A4A6E027DB8606156F96512186BEC",
    "D0": "1AC238D0E73066739379EDD96D8D402E", "D1": "82A9576038FEDFCC953110919C38C563",
    "D2": "EA4B7E860DC7CD45621B61EA1C8A8103", "D3": "2481E8ACE663BE286476FEE9E2059007",
    "E0": "4074DCD054165FD23FC9D02181BE9935", "E1": "0C25AC7DC92B8DCE037BB4BA579E8D3E",
    "E2": "EF2644AD2EA0C5D936AE0DAEC9CB178F", "E3": "E5ED3A781964459390538A1265CFEE0B",
    "E4": "C5CA663AAE0160A739B6EFEF1BA88FCA", "E5": "54244A23D4D59145DE4F67442BE3058D",
    "E6": "562CC7EE62E3198562B347512F65F227",
    "F0": "7B004A59000BDD83B4C424796F41A86A", "F1": "9E7CEFB5F7F2A224F0DC0A283955E7E4",
    "F2": "485606CD945C7E35E4F57AE8E4C3AF10", "F3": "184B66D7E9F4C7A33B3028B24773D636",
    "F4": "CA9EF0ADEF71BEAC0386E801B660419C", "F5": "49B7C22208830E558F720FD146BB3693",
    "F6": "EEF6D4FD5713ACD42DB49FB901F605FD",
}.items()}
HASHES = _H


class ErroSlim(Exception):
    pass


# ---------------------------------------------------------------------------
# Criptografia


def senha_unlock(codigo_barras: bytes, d5s: bool = False) -> bytes:
    """Senha do Slim Unlock: AES do código de barras (INQUIRY 96..111)."""
    entrada = bytes(codigo_barras[:16]).ljust(16, b" ")
    if d5s:
        if entrada == b" " * 16:
            entrada = b"\xff" * 16
        return cbc_cifra(CHAVE_UNLOCK_D5S, IV_UNLOCK, entrada)
    return cbc_cifra(CHAVE_UNLOCK_D4S, IV_UNLOCK, entrada)


def _desloca(b: bytes) -> bytes:
    n = (int.from_bytes(b[:16], "big") << 1) & ((1 << 128) - 1)
    return n.to_bytes(16, "big")


def deriva_sessao(base: bytes, semente: bytes) -> bytes:
    """DeriveSlimSessionKey: 128 rodadas, uma por bit da semente."""
    ctr = bytearray(16)
    ctr[15] = 1
    derivada = bytes(base[:16])
    s = bytes(semente[:16])
    for _ in range(128):
        ctr = bytearray(_desloca(bytes(ctr)))
        ctr[15] = (ctr[15] | (s[0] >> 7)) & 0xFF
        s = _desloca(s)
        derivada = cbc_cifra(derivada, bytes(16), bytes(ctr))
    return derivada


def mac_auth(mensagem: bytes, chaves: bytes) -> bytes:
    """ComputeSlimAuthMac: duas rodadas com as duas chaves de `chaves` (32 bytes)."""
    bloco = bytes(mensagem[:16])
    bloco = xor(bloco, cbc_cifra(chaves[:16], bytes(16), bloco))
    return xor(bloco, cbc_cifra(chaves[16:32], bytes(16), bloco))


def _plano(revisao: str, serial: bytes) -> tuple[bytes, list[int]]:
    segredo = SEGREDOS[revisao]
    chave_aes = xor(serial[:16].ljust(16, b"\x00"), segredo)
    e1 = cbc_cifra(chave_aes, segredo, bytes(16))
    e2 = cbc_cifra(chave_aes, e1, bytes(16))
    pos = []
    for i in range(16):
        n = ((e2[i] & 0xF0) >> 4) | ((e1[i] & 0x0F) << 4)
        if n & 0x0F == 0x0F:
            n -= 1
        pos.append(((n & 0xFF) << 4) | i)
    return chave_aes, pos


def chave_do_setor(revisao: str, setor: bytes, serial: bytes) -> bytes:
    """Chave do drive guardada num setor de chave criptografado (D4S 0225/0401/1071).

    `serial` são os 16 bytes do código de barras a partir do 2º caractere
    (imagem 0x1FF01, ou INQUIRY byte 97)."""
    if revisao in REVISOES_ESPALHADAS:
        return chave_espalhada(setor)
    chave_aes, pos = _plano(revisao, serial)
    return cbc_decifra(chave_aes, SEGREDOS[revisao], bytes(setor[p] for p in pos))


def chave_para_setor(revisao: str, setor: bytearray, serial: bytes, chave: bytes) -> None:
    """O inverso (para testes e simulação): grava `chave` criptografada no setor."""
    if revisao in REVISOES_ESPALHADAS:
        for p, v in zip(POSICOES_CHAVE, chave):
            setor[p] = v
        return
    chave_aes, pos = _plano(revisao, serial)
    for p, v in zip(pos, cbc_cifra(chave_aes, SEGREDOS[revisao], chave)):
        setor[p] = v


def chave_espalhada(setor: bytes) -> bytes:
    return bytes(setor[p] for p in POSICOES_CHAVE)


def revisao_que_confere(setor: bytes, serial: bytes, chave: bytes) -> str | None:
    """Qual revisão (9504/0272, 0225, 0401, 1071) faz o setor devolver `chave`."""
    if chave_espalhada(setor) == chave:
        return "9504/0272"
    for rev in REVISOES_CRIPTOGRAFADAS:
        if chave_do_setor(rev, setor, serial) == chave:
            return rev
    return None


def revisao_d4s(img: bytes) -> str | None:
    """Revisão de um firmware DG-16D4S stock pela assinatura em 0x14000 (sem biblioteca)."""
    if len(img) < 0x14100:
        return None
    return D4S_POR_ASSINATURA.get(hashlib.md5(img[0x14000:0x14100]).hexdigest())


# ---------------------------------------------------------------------------
# Hashes → marcas em 0x3F000 (MatchSlimDriveHashes)


def marcas_por_hashes(h: list[bytes]) -> tuple[bytes, int | None, str]:
    """Devolve (6 bytes para 0x3F000, byte para 0x1F000 ou None, grupo ou mensagem)."""
    m = bytearray(b"\xff" * 6)
    b1f = None
    eh = lambda i, nome: len(h) > i and h[i] == _H[nome]  # noqa: E731
    desconhecido = lambda i: (bytes(m), b1f, f"hash {i} desconhecido")  # noqa: E731
    if eh(0, "A0"):
        grupo, seq = "A", ("A1", "A2", "A3")
    elif eh(0, "B0"):
        b1f, grupo, seq = 0x60, "B", ("B1", "B2", "B3")
    elif eh(0, "D0"):
        grupo, seq = "D", ("D1", "D2", "D3")
    else:
        grupo, seq = "", ()
    if seq:
        for i, nome in enumerate(seq, 1):
            if not eh(i, nome):
                return desconhecido(i)
        return bytes(m), b1f, grupo
    for g, sim, um, dois, fim in (("C", "C0", "C1", ("B2", "C2"), None), ("E", "E0", "E1", ("E2", "E3"), None),
                                   ("F", "F0", "F1", ("F2", "F3"), None)):
        if not eh(0, sim):
            continue
        m[0] = 0xBB
        if not eh(1, um):
            return desconhecido(1)
        m[1] = 0x01
        a, b = dois
        if g == "C":
            tres_a = {"B3": 0xFF}
            tres_b = {"B3": 0xFF, "C3": 0x7F, "C4": 0x3F}
        elif g == "E":
            tres_a = {"E4": 0xFF}
            tres_b = {"E4": 0xFF, "E5": 0x3F, "E6": 0x7F}
        else:
            tres_a = {"F4": 0xFF}
            tres_b = {"F4": 0xFF, "F5": 0x3F, "F6": 0x7F}
        if eh(2, a):
            m[2], tabela = 0xFF, tres_a
        elif eh(2, b):
            m[2], tabela = 0xBB, tres_b
        else:
            return desconhecido(2)
        for nome, v in tabela.items():
            if eh(3, nome):
                m[3] = v
                return bytes(m), b1f, g
        return desconhecido(3)
    return desconhecido(0)


# ---------------------------------------------------------------------------
# Dummy.bin (BuildSlimDummyBin)

CABECALHO_DUMMY = (b"\x7f" + b"\xff" * 31 + bytes([0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                                    0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFA]))


def serial_para_arquivo(serial: bytes) -> bytes:
    """SaveSlimSerialBlock: bytes 20..23 viram FF; o Serial.bin tem 224 bytes."""
    s = bytearray(serial[:224].ljust(224, b"\xff"))
    s[20:24] = b"\xff\xff\xff\xff"
    return bytes(s)


def monta_dummy(inquiry: bytes, identify: bytes, chave: bytes, serial: bytes, setor: bytes,
                marcas: bytes = b"\xff" * 4, byte_1f000: int = 0,
                nome: bytes = NOME_DUMMY) -> bytes:
    """Dummy de 256 KB no formato do JungleFlasher (igual ao do SlimKey dele)."""
    img = bytearray(TAMANHO_FIRMWARE)
    idt = bytearray(512)
    idt[:0xB4] = identify[:0xB4]
    for i in range(46, 93, 2):                        # modelo/firmware em ordem de texto
        idt[i], idt[i + 1] = identify[i + 1], identify[i]
    img[0x2C00:0x2E00] = idt
    img[0x2E00:0x2E00 + 116] = inquiry[:116].ljust(116, b"\x00")
    img[0x5FC0:0x5FE0] = nome[:32].ljust(32, b"\x00")
    img[0xA000:0xB000] = b"\xff" * 0x1000
    img[0xA000:0xA030] = CABECALHO_DUMMY
    img[0xA030:0xA040] = chave[:16]
    img[0x1FF00:0x1FFE0] = serial[:224].ljust(224, b"\xff")
    img[0x1F000] = byte_1f000 & 0xFF
    img[SETOR_CHAVE_D4S:SETOR_CHAVE_D4S + 0x1000] = setor[:0x1000]
    img[0x3F000:0x3F004] = marcas[:4]
    return bytes(img)


# ---------------------------------------------------------------------------
# Spoof num firmware D4S stock (placa desbloqueada)


def casa_slim(destino: bytes, dummy: bytes) -> tuple[bytes, list[str]]:
    """Coloca a identidade de um Dummy do SlimKey num firmware DG-16D4S stock.

    Copia o setor de chave (0x2A000), o bloco de serial (0x1FF00) e as marcas
    (0x3F000), como o Spoof do JungleFlasher para Slim, e confere no fim que a
    chave sai do setor do Target com o serial do Target."""
    if len(destino) != TAMANHO_FIRMWARE or len(dummy) != TAMANHO_FIRMWARE:
        raise ErroSlim("Source e Target precisam ter 256 KB.")
    rev_t = revisao_d4s(destino)
    if rev_t is None:
        raise ErroSlim("O Target não é um firmware DG-16D4S stock (9504/0225/0401/0272/1071).")
    osig = texto(dummy[0x2E08:0x2E24])
    if "DG-16D4S" not in osig:
        raise ErroSlim(f"O Source não é um Dummy de DG-16D4S ({osig or 'sem INQUIRY'}).")
    rev_s = osig.split()[-1]
    if rev_s != rev_t:
        raise ErroSlim(f"O Dummy é de um {rev_s} e o Target é {rev_t}: use o stock da mesma revisão.")
    chave = dummy[0xA030:0xA040]
    notas = []
    out = bytearray(destino)
    out[SETOR_CHAVE_D4S:SETOR_CHAVE_D4S + 0x1000] = dummy[SETOR_CHAVE_D4S:SETOR_CHAVE_D4S + 0x1000]
    notas.append("Setor de chave copiado do Source.")
    serial = bytearray(dummy[SERIAL_D4S:SERIAL_D4S + 0xE0])
    if rev_t == "9504" or (rev_t == "0225" and out[0x1F000] == 0x60):
        serial[0x11:0x14] = b"\x00\x00\x00"
    else:
        serial[0x11:0x14] = b"   "
    n = 0xE0 if serial[0x9F] else (0x90 if serial[0x80] else 80)
    out[SERIAL_D4S:SERIAL_D4S + n] = serial[:n]
    notas.append(f"Serial ({n} bytes) copiado do Source.")
    s = dummy
    if s[0x3F000]:
        out[0x3F000:0x3F002] = s[0x3F000:0x3F002]
        if s[0x3F002] not in (0, 0xE5) and out[0x3F002] != 0xE5:
            out[0x3F002:0x3F004] = s[0x3F002:0x3F004]
            if s[0x3F004] not in (0, 0xE5) and out[0x3F004] != 0xE5:
                out[0x3F004:0x3F006] = s[0x3F004:0x3F006]
        notas.append(f"Marcas do firmware (0x3F000) = {hexa(out[0x3F000:0x3F006])}.")
    setor = out[SETOR_CHAVE_D4S:SETOR_CHAVE_D4S + 0x1000]
    if chave_do_setor(rev_t, setor, out[SERIAL_D4S + 1:SERIAL_D4S + 17]) != chave:
        raise ErroSlim("Conferência falhou: a chave não sai do setor do Target. Nada foi alterado.")
    notas.append(f"Conferido: o setor do Target devolve a chave {hexa(chave)}.")
    return bytes(out), notas


# ---------------------------------------------------------------------------
# Protocolo com o drive (X360USB PRO)


@dataclass
class ResultadoSlimKey:
    modelo: str
    chave: bytes
    revisao: str
    inquiry: bytes
    identify: bytes
    serial: bytes
    setor: bytes
    hashes: list[bytes] = field(default_factory=list)
    grupo: str = ""
    dummy: bytes = b""
    avisos: list[str] = field(default_factory=list)

    def arquivos(self) -> dict[str, bytes]:
        return {"Key.bin": self.chave, "Inquiry.bin": self.inquiry[:96], "Identify.bin": self.identify[:512],
                "Serial.bin": self.serial, "Dummy.bin": self.dummy}


class SlimKey:
    """Comandos do SlimKey sobre um X360USB PRO (CanalATA para o ATAPI e pacotes brutos)."""

    PRONTO = 0x72

    def __init__(self, porta, dispositivo: int = 0xA0, aviso: Callable[[str], None] | None = None) -> None:
        from .ata import CanalATA
        if not hasattr(porta, "pacote_bruto"):
            raise ErroSlim("O SlimKey precisa do X360USB PRO (pacote 0x94 para ler a chave).")
        self.p = porta
        self.dev = dispositivo
        self.ata = CanalATA(porta, timeout=10.0, dispositivo=dispositivo)
        self.aviso = aviso or (lambda _t: None)

    # -- ATAPI ------------------------------------------------------------------
    def inquiry(self) -> bytes:
        return self.ata.pacote(bytes([0x12, 0, 0, 0, 116, 0xC0]), 116)[:116].ljust(116, b"\x00")

    def identify(self) -> bytes:
        return self.ata.identify_packet()

    def _saida(self, cdb: bytes, dados: bytes, tentativas: int = 2) -> None:
        from .ata import ErroATA
        for n in range(tentativas):
            try:
                self.ata.pacote_saida(cdb, dados)
                return
            except ErroATA:
                if n == tentativas - 1:
                    raise

    def _entrada(self, cdb: bytes, n: int, tentativas: int = 2) -> bytes:
        from .ata import ErroATA
        for t in range(tentativas):
            try:
                return self.ata.pacote(cdb, n)[:n].ljust(n, b"\x00")
            except ErroATA:
                if t == tentativas - 1:
                    raise
        return b""

    def unlock(self, inquiry: bytes, d5s: bool = False) -> None:
        senha = senha_unlock(inquiry[96:112], d5s)
        cdb = bytes([0xFD, 0x0F, 0x50, 0x4C, 0x44, 0x53, 0 if d5s else 0x77, 0, 16])
        self.ata.pacote_saida(cdb, senha)

    # -- modo vendor ------------------------------------------------------------
    def intro(self, d5s: bool = False) -> int:
        self.p.escreve_reg(6, self.dev)
        self.p.escreve_reg(3, 0x79 if d5s else 0xD9)
        self.p.escreve_reg(7, 0x8D if d5s else 0x89)
        time.sleep(0.002)
        self.p.escreve_reg(6, self.dev)
        st = self.p.le_reg(7) & 0xFF
        time.sleep(0.001)
        return st

    def entra_vendor(self, d5s: bool = False, ck3i=None, segundos: float = 10.0) -> int:
        st = self.intro(False)
        if st == self.PRONTO:
            return st
        if d5s:
            st = self.intro(True)
            if st == self.PRONTO:
                return st
        if ck3i is not None:
            self.aviso(f"Intro recusada (0x{st:02X}): religando o drive pelo CK3i...")
            ck3i.habilita()
            ck3i.desliga()
            time.sleep(2.5)
            ck3i.liga()
        else:
            self.aviso(f"Intro recusada (0x{st:02X}). Desligue e ligue o drive (em menos de 1 s); "
                       "estou repetindo a intro...")
        fim = time.monotonic() + segundos
        n = 0
        while time.monotonic() < fim:
            n += 1
            st = self.intro(d5s and n % 2 == 0)
            if st == self.PRONTO:
                return st
            time.sleep(0.01 if ck3i is not None else 0.25)
        raise ErroSlim(f"O drive não entrou no modo vendor (último status 0x{st:02X}).")

    def outro(self, d5s: bool = False) -> int:
        self.p.escreve_reg(6, self.dev)
        self.p.escreve_reg(7, 0xBE if d5s else 0xF0)
        time.sleep(0.25)
        self.p.escreve_reg(6, self.dev)
        self.p.escreve_reg(7, 0x08)
        time.sleep(0.5)
        return self.p.le_reg(7) & 0xFF

    def le_chave_vendor(self) -> bytes:
        """ReadSlimDriveKey: bloco de 256 bytes pelo pacote 0x94; chave[i] = byte XOR i."""
        self.p.escreve_reg(6, self.dev)
        time.sleep(0.25)
        buf = None
        for _ in range(8):
            r = self.p.pacote_bruto(bytes([0x94, self.PRONTO, 0, 0, 0, 0]), 286)
            if len(r) == 286 and all(r[i] == self.PRONTO for i in (2, 66, 130, 194, 258)):
                buf = r[6:64] + r[70:128] + r[134:192] + r[198:256] + r[262:286]
                break
        if buf is None:
            raise ErroSlim("O adaptador não devolveu o bloco de chave (pacote 0x94). "
                           "Confira se o X360USB PRO está com firmware 20.1.")
        ini = 127 if buf[117:120] == b"\x00\x00\x00" else 117
        if len(set(buf[127:132])) == 1:
            raise ErroSlim("Bloco de chave vazio: o drive não liberou a chave.")
        return bytes(buf[ini + i] ^ i for i in range(16))

    # -- conferência da chave -----------------------------------------------------
    def confere_chave(self, chave: bytes, d5s: bool = False) -> bool:
        if d5s:
            sessao = deriva_sessao(chave, IV_SEGURO)
            req = bytearray(74)
            req[8], req[9] = 0x28, 64
            req[10:26] = cbc_cifra(sessao, IV_SEGURO, JUNGLE)
            req[26:42] = cbc_cifra(sessao, req[10:26], COMMADORE)
            req[42:58] = IV_SEGURO
            mac = mac_auth(GENUINE, bytes(req[10:42]))
            req[58:74] = deriva_sessao(sessao, mac)
            pagina = 0x28
        else:
            req = bytearray(58)
            req[8], req[9] = 0x3B, 48
            req[10:26] = cbc_cifra(chave, IV_SEGURO, JUNGLE)
            req[26:42] = cbc_cifra(chave, req[10:26], COMMADORE)
            req[42:58] = IV_SEGURO
            pagina = 0x3B
        self._saida(bytes([0x55, 0, 0, 0, 0, 0, 0, 0, len(req)]), bytes(req))
        r = self._entrada(bytes([0x5A, 0, pagina, 0, 0, 0, 0, 0, 58]), 58)
        return (cbc_decifra(JUNGLE, IV_SEGURO, r[10:26]) == bytes(16)
                and cbc_decifra(JUNGLE, r[10:26], r[26:42]) == COMMADORE)

    # -- canal seguro ---------------------------------------------------------------
    def troca_segura(self, pagina: int, comando: bytes, pagina_resposta: int | None = None) -> bytes:
        pac = bytearray(58)
        pac[1], pac[8], pac[9] = 56, pagina, 48
        pac[10:26] = cbc_cifra(JUNGLE, IV_SEGURO, JUNGLE)
        pac[26:42] = cbc_cifra(JUNGLE, pac[10:26], bytes(16))
        pac[42:58] = cbc_cifra(JUNGLE, pac[26:42], comando)
        self._saida(bytes([0x55, 0, 0, 0, 0, 0, 0, 0, 58]), bytes(pac))
        time.sleep(0.001)
        r = self._entrada(bytes([0x5A, 0, pagina_resposta or pagina, 0, 0, 0, 0, 0, 58]), 58)
        p0 = cbc_decifra(JUNGLE, IV_SEGURO, r[10:26])
        p1 = cbc_decifra(JUNGLE, r[10:26], r[26:42])
        p3 = cbc_decifra(JUNGLE, b"\xff" * 16, p1)
        dados = cbc_decifra(JUNGLE, bytes(16), p3)
        if p0 != JUNGLE:
            raise ErroSlim(f"Canal seguro: resposta inválida na página 0x{pagina:02X}.")
        return dados

    def le_bloco_seguro(self, area: int, setor: int, offset: int) -> bytes:
        cmd = bytearray(16)
        cmd[0], cmd[11] = 4, 16
        cmd[5], cmd[6], cmd[7] = area, setor, offset & 0xFF
        return self.troca_segura(0x21, bytes(cmd))

    def le_hash(self, indice: int) -> bytes:
        cmd = bytearray(16)
        cmd[13], cmd[14] = 16, indice
        return self.troca_segura(0x23, bytes(cmd))


def _modelo_d5s(inquiry: bytes) -> bool:
    return b"DG-16D5S" in inquiry[8:36]


def extrai_slimkey(porta, ck3i=None, aviso: Callable[[str], None] | None = None,
                   progresso: Callable[[int, int], None] | None = None,
                   unlock: bool = True) -> ResultadoSlimKey:
    """SlimKey completo. Só lê do drive (nada é gravado na flash)."""
    aviso = aviso or (lambda _t: None)
    porta.assume_leitor()
    s = SlimKey(porta, aviso=aviso)
    inq = s.inquiry()
    idt = s.identify()
    osig = texto(inq[8:36])
    if not osig.startswith("PLDS") or ("DG-16D4S" not in osig and "DG-16D5S" not in osig):
        raise ErroSlim(f"O drive conectado não é um Lite-On Slim stock ({osig or 'sem resposta'}).")
    d5s = _modelo_d5s(inq)
    aviso(f"Drive: {osig}  ·  código de barras {texto(inq[96:116])}")
    if unlock:
        from .ata import ErroATA
        try:
            s.unlock(inq, d5s)
        except ErroATA:
            if not d5s:
                raise
            s.unlock(inq, False)          # alguns D5S aceitam o unlock do D4S (o JF manda só esse)
        aviso("Unlock enviado.")
    s.entra_vendor(d5s, ck3i)
    try:
        chave = s.le_chave_vendor()
    finally:
        s.outro(d5s)
    aviso(f"Chave lida do drive: {hexa(chave)}. Conferindo...")
    time.sleep(3)
    if not s.confere_chave(chave, d5s):
        raise ErroSlim(f"O drive não confirmou a chave {hexa(chave)}. Nada foi salvo.")
    aviso("Chave confirmada pelo próprio drive.")

    total = 16 * 16 + 2 * 16 + 4
    feito = 0
    setor = bytearray()
    for sec in range(16):
        for off in range(0, 0x100, 16):
            setor += s.le_bloco_seguro(0, sec, off)
            feito += 1
            if progresso:
                progresso(feito, total)
    setor = bytes(setor)
    rev = revisao_que_confere(setor, inq[97:113], chave)
    if rev is None:
        raise ErroSlim("O setor de chave lido não devolve a chave do drive (setor NÃO conferido).")
    aviso(f"Setor de chave conferido (tipo {rev}).")

    bruto = bytearray()
    for sec in (8, 9):
        for off in range(0, 0x100, 16):
            bruto += s.le_bloco_seguro(3, sec, off + 6)
            feito += 1
            if progresso:
                progresso(feito, total)
    # Como no JF 0.1.96: 80 bytes do serial em 0xD0 e, colados a ele (serial + 0x80), os
    # 96 bytes seguintes em 0x140 (o Serial.bin real tem dados ali: 01 04 01 00 02 01 'ST' ...).
    serial = bytearray(b"\xff" * 224)
    serial[:80] = bruto[0xD0:0x120]
    serial[0x80:0xE0] = bruto[0x140:0x1A0]
    serial = serial_para_arquivo(bytes(serial))

    hashes = []
    for i in range(4):
        try:
            hashes.append(s.le_hash(i))
        except Exception as e:  # noqa: BLE001  (sem hash: o dummy sai sem as marcas)
            aviso(f"Hash {i} não lido ({e}).")
            break
        feito += 1
        if progresso:
            progresso(feito, total)
    marcas, b1f, grupo = marcas_por_hashes(hashes)
    res = ResultadoSlimKey(modelo=osig, chave=chave, revisao=rev, inquiry=inq, identify=idt,
                           serial=serial, setor=setor, hashes=hashes, grupo=grupo)
    if len(grupo) != 1:
        res.avisos.append(f"Hashes do firmware: {grupo}; o Dummy sai sem as marcas de grupo.")
    res.dummy = monta_dummy(inq, idt, chave, serial, setor, marcas, b1f or 0)
    return res
