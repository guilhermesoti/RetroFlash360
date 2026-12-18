"""Análise de imagens de firmware (256 KB) dos leitores do Xbox 360.

Descobre de que leitor é a imagem, qual versão, onde fica a chave (DVD key) e
onde ficam INQUIRY, IDENTIFY e serial. As regras de cada família seguem o que o
JungleFlasher faz. A referência pública é a reconstrução do JungleFlasherWeb,
reescrita aqui do zero e em português.

Famílias:
  Samsung TS-H943 (MS25/MS28)  -> texto puro, chave num "registro" a partir de 0x4016
  Hitachi GDR-3120L (32 a 79)  -> texto puro, modelo pelo checksum de revisão
  BenQ VAD6038                 -> texto puro, chave no setor 0xA000-0xEFFF
  Lite-On DG-16D2S/D4S/D5S     -> imagem embaralhada; modelo por assinatura;
                                   chave espalhada byte a byte no setor de chave
  Dummy do DVDKey (JungleFlasher) -> arquivo-resumo com a chave em 0xA030
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import slim
from .slim import SETOR_CHAVE_D4S
from .util import TAMANHO_FIRMWARE, hexa, le32, procura_identify, procura_inquiry, texto, troca_pares

# ---------------------------------------------------------------------------
# Tabelas

# Hitachi: checksum de revisão -> (modelo, offset da chave). 15 revisões conhecidas.
HITACHI_REVISOES = {
    0x2F0D9D76: ("GDR3120L 0032", 0x4F00),
    0x1F90D17E: ("GDR3120L 0036", 0x4F00),
    0x673151C9: ("GDR3120L 0040", 0x4F00),
    0xFC84038C: ("GDR3120L 0046", 0x4F00),
    0x010C5FD1: ("GDR3120L 0047", 0x4F00),
    0xB2CE9A7E: ("GDR3120L 0058", 0x4F00),
    0x0F14E0C6: ("GDR3120L 0059", 0x4F00),
    0x2DF679D5: ("GDR3120L 0078 (4B00)", 0x4B00),
    0x9FC72E42: ("GDR3120L 0078 (4C30)", 0x4C30),
    0xC098682C: ("GDR3120L 0078 (4D20)", 0x4D20),
    0x5857B477: ("GDR3120L 0078 (4E10)", 0x4E10),
    0xA068C006: ("GDR3120L 0079 (4B00)", 0x4B00),
    0x30579292: ("GDR3120L 0079 (4C30)", 0x4C30),
    0x3C24A460: ("GDR3120L 0079 (4D20)", 0x4D20),
    0xCAC9FAA7: ("GDR3120L 0079 (4E10)", 0x4E10),
}

# Lite-On: os 6 bytes em 0x1D000 dizem em qual setor de 4 KB está a chave.
LITEON_MARCA_SETOR = {
    bytes.fromhex("f14cb6794bab"): 0x1A000,
    bytes.fromhex("d96c0a275f52"): 0x1C000,
    bytes.fromhex("d6046838d063"): 0x1E000,
    bytes.fromhex("9c4dc95a23d0"): 0x1B000,
}
# Lite-On: posição (dentro do setor de chave) de cada um dos 16 bytes da chave.
LITEON_POSICOES_CHAVE = (0x138, 0xAEC, 0x742, 0x680, 0xECD, 0xB34, 0x83F, 0x725,
                         0x52A, 0x201, 0x9DF, 0x023, 0x4A0, 0x59A, 0x3FE, 0xF49)
# Lite-On slim cujo setor de chave é criptografado por cima (precisa da etapa 2).
LITEON_SETOR_CRIPTOGRAFADO = {"0225", "0401", "1071"}

BENQ_POR_POSICAO_INQUIRY = {
    0x253A: "VAD6038 62430C", 0x2D57: "VAD6038 62430C", 0x26A0: "VAD6038 62430C",
    0x26A5: "VAD6038 64930C", 0x2D5C: "VAD6038 64930C",
    0x26DC: "VAD6038 04421C (0442)",
}

LINHA_VAZIA = b"\xff" * 16
CHAVE_ZERADA = b"\x00" * 16


# ---------------------------------------------------------------------------
# Resultado


@dataclass
class Firmware:
    familia: str = "Desconhecido"
    modelo: str = ""
    versao: str = ""
    chave: bytes | None = None
    offset_chave: int | None = None
    chave_espalhada: bool = False         # Lite-On: 16 bytes em posições diferentes
    chave_situacao: str = ""              # "ok", "zerada", "criptografada", "não encontrada"
    offset_inquiry: int | None = None
    offset_identify: int | None = None
    offset_serial: int | None = None
    tamanho_serial: int = 0
    pode_gravar: bool = True              # um Dummy não é firmware de verdade
    checksum_ok: bool | None = None       # Hitachi (None = campo zerado, como nos stocks do pack)
    identify_em_texto: bool = False       # BenQ e Dummy guardam o IDENTIFY já legível
    stock_identico: str | None = None     # igual byte a byte a um stock da biblioteca
    avisos: list[str] = field(default_factory=list)

    @property
    def chave_hex(self) -> str:
        return hexa(self.chave) if self.chave else "—"

    def resumo(self) -> str:
        linhas = [
            f"Família ......: {self.familia}",
            f"Modelo .......: {self.modelo or '—'}",
            f"Versão .......: {self.versao or '—'}",
            f"Chave (DVD key): {self.chave_hex}  [{self.chave_situacao or '—'}]",
        ]
        if self.offset_chave is not None:
            tipo = "setor (bytes espalhados)" if self.chave_espalhada else "offset"
            linhas.append(f"Local da chave: {tipo} 0x{self.offset_chave:05X}")
        if self.checksum_ok is not None:
            linhas.append(f"Checksum .....: {'OK' if self.checksum_ok else 'ERRADO'}")
        if self.stock_identico:
            linhas.append(f"Idêntico a ...: {self.stock_identico}")
        if not self.pode_gravar:
            linhas.append("Uso ..........: só como ORIGEM (não é imagem para gravar)")
        for a in self.avisos:
            linhas.append(f"Aviso: {a}")
        return "\n".join(linhas)


# ---------------------------------------------------------------------------
# Hitachi


def checksum_revisao_hitachi(img: bytes) -> int:
    """Soma das palavras de 0xB000 a 0x1AFF8 (a última lida fica fora), negada."""
    soma = 0
    for i in range(0xB000, 0x1AFFC, 4):
        soma = (soma + le32(img, i)) & 0xFFFFFFFF
    return (-soma) & 0xFFFFFFFF


def checksum_firmware_hitachi(img: bytes) -> int:
    """Soma de 0x6000 até antes de 0x3E7FC (onde fica o checksum guardado), negada."""
    soma = 0
    for i in range(0x6000, 0x3E7FC, 4):
        soma = (soma + le32(img, i)) & 0xFFFFFFFF
    return (-soma) & 0xFFFFFFFF


def corrige_checksum_hitachi(img: bytearray) -> None:
    img[0x3E7FC:0x3E800] = checksum_firmware_hitachi(bytes(img)).to_bytes(4, "little")


def _analisa_hitachi(img: bytes, fw: Firmware) -> None:
    fw.familia = "Hitachi-LG GDR-3120L (Phat)"
    fw.offset_inquiry = procura_inquiry(img, 0x3C000, 0x3E000)
    fw.offset_identify = procura_identify(img, 0x3C000, 0x3E000)
    if fw.offset_inquiry < 0:
        fw.offset_inquiry = None
        fw.avisos.append("INQUIRY não encontrado em 0x3C000-0x3E000.")
    rev = checksum_revisao_hitachi(img)
    if rev not in HITACHI_REVISOES:
        fw.modelo = "revisão desconhecida"
        fw.chave_situacao = "não encontrada"
        fw.avisos.append(f"Checksum de revisão 0x{rev:08X} não está na tabela (imagem corrompida?).")
        return
    fw.modelo, fw.offset_chave = HITACHI_REVISOES[rev]
    fw.chave = img[fw.offset_chave:fw.offset_chave + 16]
    fw.offset_serial, fw.tamanho_serial = 0x4F80, 20
    guardado = le32(img, 0x3E7FC)
    if guardado == 0:
        fw.avisos.append("Checksum do firmware zerado (normal nos stocks do pack; é recalculado ao casar).")
    else:
        fw.checksum_ok = checksum_firmware_hitachi(img) == guardado
    if img[0x37F0] != 0xFF:
        fw.versao = texto(img[0x37F0:0x3810])
    elif img[0x3474] == 0xFF:
        fw.versao = "Stock"
    else:
        fw.versao = "Modificado (CFW)"


# ---------------------------------------------------------------------------
# Samsung


def _analisa_samsung(img: bytes, fw: Firmware) -> None:
    fw.familia = "Samsung TS-H943"
    fw.modelo = "TS-H943 MS25" if (img[0x868] == 0xE6 and img[0x869] == 0xA0 and img[0x86E] == 0xBD) \
        else "TS-H943 MS28"
    if img[0xFFE0] not in (0x00, 0xFF):
        fw.versao = texto(img[0xFFE0:0x10000])
    # Registros de 42 bytes a partir de 0x4016: a chave está 4 bytes dentro do
    # registro anterior ao primeiro registro vazio (20 x 0xFF).
    n = 0x4016
    while n < 0x5000:
        if img[n:n + 20] == b"\xff" * 20:
            break
        n += 42
    if n > 0x49E0 or n == 0x4016:
        fw.chave_situacao = "não encontrada"
        fw.avisos.append("Setor de chave Samsung vazio ou danificado.")
        return
    fw.offset_chave = n - 42 + 4
    fw.chave = img[fw.offset_chave:fw.offset_chave + 16]


# ---------------------------------------------------------------------------
# BenQ


def _analisa_benq(img: bytes, fw: Firmware, pos_inquiry: int) -> None:
    fw.familia = "BenQ VAD6038"
    fw.modelo = BENQ_POR_POSICAO_INQUIRY[pos_inquiry]
    if img[0x5FE0] != 0:
        fw.versao = texto(img[0x5FE0:0x6000])
    # A chave: no primeiro bloco de 4 KB (0xA000..0xEFFF, menos 0xD000) cuja última
    # linha está vazia, são os 16 bytes antes da primeira linha vazia (a partir da 3ª).
    for bloco in range(0xA000, 0xF000, 0x1000):
        if bloco == 0xD000 or img[bloco + 0xFF0:bloco + 0x1000] != LINHA_VAZIA:
            continue
        for n in range(32, 0x1000, 16):
            if img[bloco + n + 16:bloco + n + 32] == LINHA_VAZIA:
                fw.offset_chave = bloco + n
                fw.chave = img[bloco + n:bloco + n + 16]
                break
        if fw.chave is not None:
            break
    if fw.chave is None:
        fw.chave_situacao = "não encontrada"
    fw.offset_serial, fw.tamanho_serial = 0xFF00, 80
    fw.identify_em_texto = True


# ---------------------------------------------------------------------------
# Lite-On


def setor_chave_liteon(img: bytes) -> int | None:
    return LITEON_MARCA_SETOR.get(img[0x1D000:0x1D006])


def le_chave_espalhada(img: bytes, setor: int) -> bytes:
    return bytes(img[setor + p] for p in LITEON_POSICOES_CHAVE)


def grava_chave_espalhada(img: bytearray, setor: int, chave: bytes) -> None:
    for p, b in zip(LITEON_POSICOES_CHAVE, chave):
        img[setor + p] = b


def _analisa_d4s_sem_biblioteca(img: bytes, fw: Firmware, rev: str) -> None:
    fw.familia, fw.modelo = "Lite-On DG-16D4S (Slim)", f"DG-16D4S {rev}"
    fw.versao = "Stock (assinatura do JungleFlasher)"
    fw.offset_chave, fw.chave_espalhada = SETOR_CHAVE_D4S, True
    _chave_d4s(img, fw, rev)


def _chave_d4s(img: bytes, fw: Firmware, rev: str) -> None:
    """Chave de um D4S: espalhada (9504/0272) ou criptografada pelo serial (0225/0401/1071)."""
    setor = img[SETOR_CHAVE_D4S:SETOR_CHAVE_D4S + 0x1000]
    fw.offset_serial, fw.tamanho_serial = 0x1FF00, 224
    if setor == b"\xff" * 0x1000:
        fw.chave, fw.chave_situacao = b"\xff" * 16, "zerada"
        fw.avisos.append("Setor de chave (0x2A000) apagado.")
        return
    fw.chave = slim.chave_do_setor(rev, setor, img[0x1FF01:0x1FF11])
    if rev in slim.REVISOES_CRIPTOGRAFADAS:
        fw.avisos.append(f"Chave do {rev} descriptografada do setor 0x2A000 com o serial do drive "
                         f"({texto(img[0x1FF00:0x1FF14])}).")


# Assinaturas do JungleFlasher (MD5 dos 256 bytes em 0x14000/0x14100) -> (família, modelo).
# Assim o programa reconhece os Lite-On e acha a chave mesmo sem a pasta de referência.
_LITEON_EMBUTIDO = {
    (0x14100, "caf8493e38c9696294a35508bc5c1971"): ("Lite-On DG-16D2S (Phat)", "DG-16D2S 74850C"),
    (0x14100, "d43e98ba3c7c4b7ecdfb9c2be1d7f12d"): ("Lite-On DG-16D2S (Phat)", "DG-16D2S 83850C"),
    (0x14100, "95aab742d876bffb67b656bab6cac21a"): ("Lite-On DG-16D2S (Phat)", "DG-16D2S 83850C"),
    (0x14100, "85388f02648d504025ddb7b538c10e14"): ("Lite-On DG-16D2S (Phat)", "DG-16D2S 83850C"),
    (0x14100, "4765594cb9c1c3484788fd2c8ec02c8a"): ("Lite-On DG-16D2S (Phat)", "DG-16D2S 83850C"),
    (0x14100, "ae2147029ba272aeb5fdd6b698557407"): ("Lite-On DG-16D2S (Phat)", "DG-16D2S 93450C"),
    (0x14100, "95d816bde3f6a7b5715e0b9a3ca99ea2"): ("Lite-On DG-16D2S (Phat)", "DG-16D2S 02510C"),
    (0x14000, "1c8ecccc9769c2aca67c977587f4d31d"): ("Lite-On LTU", "LTU 1175"),
    (0x14000, "801cfc0fd530ff9ce39e521a44508299"): ("Lite-On LTU", "LTU 1532"),
    (0x14000, "52ef65afb2ab387fc51e7a4b243f8d29"): ("Lite-On LTU", "LTU DL10N"),
    (0x14000, "7a2df296b971fbb11268f41cb07ffb79"): ("Lite-On LTU", "LTU 0225"),
    (0x14000, "ae5815e2c3d9e91f70534d98cce505bd"): ("Lite-On LTU", "LTU 0401"),
    (0x14000, "cb39d888de0bcaffadc827961054732d"): ("Lite-On LTU", "LTU 1071"),
    (0x14100, "88b41950d70ef636531d1f9c00c74f8c"): ("Lite-On LTU2", "LTU2 1175"),
    (0x14100, "d75c199c02058d7a92ecdb63f4206c80"): ("Lite-On LTU2", "LTU2 1532"),
    (0x14100, "7d22e93eaf9adf6dd093717745c1c3b4"): ("Lite-On LTU2", "LTU2 0272"),
    (0x14100, "73a68216ba3c16e0e8cf20316557491b"): ("Lite-On LTU2", "LTU2 0225"),
    (0x14100, "9fd6bb92d1e63cd6ded661e313729f07"): ("Lite-On LTU2", "LTU2 0401"),
    (0x14100, "006ff3ddc1079178e6d31da749260199"): ("Lite-On LTU2", "LTU2 1071"),
}


def liteon_embutido(img: bytes) -> tuple[str, str] | None:
    import hashlib
    for off in (0x14100, 0x14000):
        r = _LITEON_EMBUTIDO.get((off, hashlib.md5(img[off:off + 0x100]).hexdigest()))
        if r is None:
            continue
        familia, modelo = r
        if modelo == "LTU2 1175":                       # a mesma base serve 1175 e DL10N 0500/0502
            modelo = {0x03: "LTU2 0500", 0x0B: "LTU2 0502"}.get(img[0x13930], modelo)
        elif modelo == "LTU DL10N":
            modelo = {0x5D: "LTU 0500", 0x55: "LTU 0502"}.get(img[0x1E430], modelo)
        return familia, modelo
    return None


def _analisa_liteon(img: bytes, fw: Firmware, biblioteca) -> None:
    ref = biblioteca.liteon_por_assinatura(img) if biblioteca else None
    rev_d4s = slim.revisao_d4s(img)
    if ref is None and rev_d4s:
        _analisa_d4s_sem_biblioteca(img, fw, rev_d4s)
        return
    if ref is None and liteon_embutido(img):
        fw.familia, fw.modelo = liteon_embutido(img)
        setor = setor_chave_liteon(img)
        if setor is None:
            fw.chave_situacao = "não encontrada"
            fw.avisos.append("Marca do setor de chave (0x1D000) desconhecida.")
            return
        fw.offset_chave, fw.chave_espalhada = setor, True
        fw.chave = le_chave_espalhada(img, setor)
        fw.versao = ("v1.0 (reconhecido pela assinatura do JungleFlasher)" if "LTU" in fw.familia
                     else "Stock (reconhecido pela assinatura do JungleFlasher)")
        if fw.familia == "Lite-On LTU":
            fw.chave_situacao = "criptografada"
            fw.avisos.append("LTU v1: a chave fica codificada em 0x1EFF0 (decodificação ainda não implementada).")
        return
    if ref is None:
        fw.familia = "Lite-On (imagem embaralhada)"
        fw.modelo = "não identificado"
        fw.chave_situacao = "não encontrada"
        fw.avisos.append("Não bateu com nenhum firmware de referência. Aponte a pasta de firmwares "
                         "stock do JungleFlasher (--biblioteca) ou a imagem é CFW/corrompida.")
        return
    fw.familia, fw.modelo = ref.familia, ref.modelo
    versao = fw.modelo.split()[-1]
    ltu = fw.familia in ("Lite-On LTU", "Lite-On LTU2")
    setor = setor_chave_liteon(img)
    if setor is None and "D4S" in fw.modelo:
        setor = 0x2A000
    if setor is None:
        fw.chave_situacao = "não encontrada"
        fw.avisos.append("Marca do setor de chave (0x1D000) desconhecida.")
        return
    fw.offset_chave, fw.chave_espalhada = setor, True
    fw.chave = le_chave_espalhada(img, setor)
    n = biblioteca.diferencas_fora_da_chave(img, ref, setor)
    if ltu:
        fw.versao = (f"{fw.familia.split()[-1]} v1.0 (base {ref.arquivo}; {n} bytes são os dados deste drive)"
                     if n else f"{fw.familia.split()[-1]} v1.0 (igual a {ref.arquivo})")
    elif n == 0:
        fw.versao = f"Stock (igual a {ref.arquivo}, fora a chave)"
    else:
        fw.versao = f"Mesmo código-base do {fw.modelo}, mas {n} bytes diferentes fora da chave (CFW?)"
    if fw.familia == "Lite-On LTU":
        fw.chave_situacao = "criptografada"
        fw.avisos.append("LTU v1: a chave fica codificada em 0x1EFF0 (decodificação ainda não implementada).")
    if "D4S" in fw.modelo and versao in LITEON_SETOR_CRIPTOGRAFADO:
        _chave_d4s(img, fw, versao)


# ---------------------------------------------------------------------------
# Dummy do DVDKey/SlimKey (JungleFlasher)


def _analisa_dummy(img: bytes, fw: Firmware, pos: int) -> None:
    fw.familia = "Dummy (resumo do DVDKey/SlimKey do JungleFlasher)"
    fw.modelo = texto(img[pos + 8:pos + 36])
    fw.versao = texto(img[0x5FC0:0x5FE0]) or "—"
    fw.offset_chave = 0xA030
    fw.chave = img[0xA030:0xA040]
    fw.offset_serial, fw.tamanho_serial = 0x1FF00, 224
    fw.pode_gravar = False
    fw.identify_em_texto = True
    if "DG-16D4S" in fw.modelo:
        setor = img[SETOR_CHAVE_D4S:SETOR_CHAVE_D4S + 0x1000]
        rev = slim.revisao_que_confere(setor, img[0x1FF01:0x1FF11], fw.chave)
        if rev:
            fw.avisos.append(f"SlimKey conferido: o setor de chave ({rev}) devolve esta chave. "
                             "Serve de Source para um D4S stock da mesma revisão (placa desbloqueada).")
        elif setor.count(0) < 0x1000:
            fw.chave_situacao = "não confere"
            fw.avisos.append("O setor de chave deste Dummy NÃO devolve a chave em 0xA030.")


# ---------------------------------------------------------------------------


def analisa(img: bytes, biblioteca=None) -> Firmware:
    """Analisa uma imagem de 256 KB. `biblioteca` (opcional) reconhece os Lite-On e os stocks."""
    fw = Firmware()
    if len(img) != TAMANHO_FIRMWARE:
        fw.avisos.append(f"Tamanho {len(img)} bytes; firmware de leitor tem {TAMANHO_FIRMWARE} (256 KB).")
        if len(img) < TAMANHO_FIRMWARE:
            return fw
        img = img[:TAMANHO_FIRMWARE]
    if img == b"\xff" * TAMANHO_FIRMWARE:
        fw.familia = "Flash apagada (tudo 0xFF)"
        fw.chave_situacao = "não encontrada"
        return fw

    pos = procura_inquiry(img, 0x2000, 0x3000)
    ident = procura_identify(img, 0x2000, 0x3000)
    if pos >= 0:
        fw.offset_inquiry = pos
    if ident >= 0:
        fw.offset_identify = ident

    if pos == 0x20B4:
        _analisa_samsung(img, fw)
    elif pos == 0x20B2:
        _analisa_hitachi(img, fw)
    elif pos in BENQ_POR_POSICAO_INQUIRY:
        _analisa_benq(img, fw, pos)
    elif pos == 0x2E00:
        _analisa_dummy(img, fw, pos)
    elif pos < 0:
        _analisa_liteon(img, fw, biblioteca)
    else:
        fw.avisos.append(f"INQUIRY em 0x{pos:05X}, posição que nenhuma família conhecida usa.")

    if fw.chave is not None and not fw.chave_situacao:
        if len(set(fw.chave)) == 1 and fw.chave not in (CHAVE_ZERADA, LINHA_VAZIA):
            fw.chave_situacao = "genérica (placeholder, não é chave de console)"
        elif fw.chave == CHAVE_ZERADA:
            fw.chave_situacao = "zerada"
        elif fw.chave == LINHA_VAZIA:
            fw.chave_situacao = "vazia (0xFF)"
        else:
            fw.chave_situacao = "ok"
    if biblioteca is not None:
        fw.stock_identico = biblioteca.identico(img)
    return fw


def strings_identidade(img: bytes, fw: Firmware) -> dict[str, str]:
    """INQUIRY e IDENTIFY legíveis (para mostrar ao usuário)."""
    out: dict[str, str] = {}
    if fw.offset_inquiry is not None:
        q = img[fw.offset_inquiry:fw.offset_inquiry + 96]
        out["inquiry"] = texto(q[8:36])
    if fw.offset_identify is not None:
        d = img[fw.offset_identify:fw.offset_identify + 180]
        t = (lambda b: b) if fw.identify_em_texto else troca_pares
        out["identify_modelo"] = texto(t(d[54:94]))
        out["identify_firmware"] = texto(t(d[46:54]))
        # No Dummy o serial continua com os bytes trocados (o JungleFlasher só desfaz o modelo).
        ts = troca_pares if (not fw.identify_em_texto or fw.familia.startswith("Dummy")) else t
        out["identify_serial"] = texto(ts(d[20:40]))
    return out
