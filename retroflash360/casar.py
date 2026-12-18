"""Casar leitor: gravar a chave do console numa imagem de firmware.

Uso de bancada: o leitor original morreu (ou a placa queimou). Você tem a chave
do console (de um dump antigo, do Dummy do DVDKey ou do KV da NAND) e um leitor
de troca. Pega-se o firmware STOCK do modelo do leitor de troca, grava-se a chave
nele e grava-se a imagem no leitor de troca. O console aceita o leitor.

Etapa 1 (este arquivo): Samsung, BenQ, Hitachi e Lite-On Phat.
Lite-On Slim DG-16D4S: a chave mora num setor criptografado pelo serial do drive,
então o Spoof copia setor + serial do Dummy do SlimKey (slim.casa_slim).
"""

from __future__ import annotations

from .firmware import Firmware, analisa, corrige_checksum_hitachi, grava_chave_espalhada


class ErroCasar(Exception):
    pass


def casa_chave(destino: bytes, chave: bytes, biblioteca=None,
               origem: bytes | None = None, copiar_identidade: bool = False) -> tuple[bytes, Firmware]:
    """Devolve (nova imagem, análise da nova imagem).

    `destino`  imagem de firmware que vai para o leitor (de preferência o stock do modelo).
    `chave`    16 bytes da DVD key do console.
    `origem`   (opcional) dump do leitor original, para copiar INQUIRY/IDENTIFY/serial
               quando os dois leitores são da mesma família.
    """
    if len(chave) != 16:
        raise ErroCasar("A chave precisa ter 16 bytes.")
    if chave in (b"\x00" * 16, b"\xff" * 16):
        raise ErroCasar("Chave zerada/vazia: confira de onde ela veio.")

    fw = analisa(destino, biblioteca)
    if not fw.pode_gravar:
        raise ErroCasar("A imagem de destino é um Dummy: escolha um firmware de verdade.")
    if fw.offset_chave is None:
        raise ErroCasar(f"Não sei onde fica a chave nesta imagem ({fw.familia} {fw.modelo}).")
    if "LTU" in fw.familia:
        raise ErroCasar("LTU/LTU2: casar com outro console exige o Key C/R (ainda não implementado). "
                        "Para regravar o próprio drive use 'Restaurar backup'.")
    if "Slim" in fw.familia:
        raise ErroCasar("Lite-On Slim: a chave fica num setor criptografado pelo serial do drive. "
                        "Use como Source o Dummy.bin do SlimKey do drive original (DVDKey 32 → SlimKey); "
                        "o Spoof copia o setor de chave e o serial para o Target D4S stock.")

    img = bytearray(destino)
    if fw.chave_espalhada:
        grava_chave_espalhada(img, fw.offset_chave, chave)
    else:
        img[fw.offset_chave:fw.offset_chave + 16] = chave

    if copiar_identidade:
        if origem is None:
            raise ErroCasar("Para copiar a identidade é preciso o dump do leitor original.")
        fo = analisa(origem, biblioteca)
        if fo.familia != fw.familia:
            raise ErroCasar(f"Identidade só se copia entre leitores da mesma família "
                            f"({fo.familia} -> {fw.familia}).")
        for campo, tam in (("offset_inquiry", 96), ("offset_identify", 180)):
            a, b = getattr(fo, campo), getattr(fw, campo)
            if a is not None and b is not None:
                img[b:b + tam] = origem[a:a + tam]
        if fo.offset_serial is not None and fw.offset_serial is not None:
            t = min(fo.tamanho_serial, fw.tamanho_serial)
            img[fw.offset_serial:fw.offset_serial + t] = origem[fo.offset_serial:fo.offset_serial + t]

    if fw.familia.startswith("Hitachi"):
        corrige_checksum_hitachi(img)

    nova = bytes(img)
    conf = analisa(nova, biblioteca)
    if conf.chave != chave:
        raise ErroCasar("Conferência falhou: a chave lida de volta não é a gravada.")
    return nova, conf


# ---------------------------------------------------------------------------
# Key C/R (LTU2): casar uma placa LTU2 com outro console

CR_TAMANHO = 9538          # C-R.bin do J-Runner/JungleFlasher
CR_OFFSET = 0x2D900        # onde a LTU2 guarda os desafios/respostas do console


def casa_ltu2(base: bytes, chave: bytes, cr: bytes, biblioteca=None) -> tuple[bytes, Firmware]:
    """Como o "Key C/R" do JungleFlasher para LTU2: C-R.bin inteiro em 0x2D900 e a chave do console
    espalhada no setor de chave (0x1C000). `base` deve ser o backup da PRÓPRIA placa, que já tem os
    dados de série dela; só a área de C/R e os 16 bytes da chave mudam."""
    if len(chave) != 16 or chave in (b"\x00" * 16, b"\xff" * 16):
        raise ErroCasar("Chave do console inválida.")
    if len(cr) != CR_TAMANHO:
        raise ErroCasar(f"C-R.bin com {len(cr)} bytes; o certo é {CR_TAMANHO}.")
    fw = analisa(base, biblioteca)
    if fw.familia != "Lite-On LTU2" or fw.offset_chave is None:
        raise ErroCasar(f"A base precisa ser um firmware LTU2 (é {fw.familia} {fw.modelo}).")
    img = bytearray(base)
    img[CR_OFFSET:CR_OFFSET + CR_TAMANHO] = cr
    grava_chave_espalhada(img, fw.offset_chave, chave)
    nova = bytes(img)
    conf = analisa(nova, biblioteca)
    if conf.chave != chave or nova[CR_OFFSET:CR_OFFSET + CR_TAMANHO] != cr:
        raise ErroCasar("Conferência do Key C/R falhou.")
    fora = sum(1 for i, (a, b) in enumerate(zip(base, nova))
               if a != b and not CR_OFFSET <= i < CR_OFFSET + CR_TAMANHO)
    if fora > 16:
        raise ErroCasar(f"O Key C/R mexeu em {fora} bytes fora da área de C/R (esperado: só os 16 da chave).")
    return nova, conf
