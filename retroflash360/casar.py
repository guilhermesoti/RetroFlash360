"""Casar leitor: gravar a chave do console numa imagem de firmware.

Uso de bancada: o leitor original morreu (ou a placa queimou). Você tem a chave
do console (de um dump antigo, do Dummy do DVDKey ou do KV da NAND) e um leitor
de troca. Pega-se o firmware STOCK do modelo do leitor de troca, grava-se a chave
nele e grava-se a imagem no leitor de troca. O console aceita o leitor.

Etapa 1 (este arquivo): Samsung, BenQ, Hitachi e Lite-On Phat.
Lite-On Slim precisa refazer a criptografia do setor de chave: fica para a etapa 2.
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
        raise ErroCasar("Lite-On Slim: gravar chave exige refazer a criptografia do setor de chave "
                        "(etapa 2 do projeto).")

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
