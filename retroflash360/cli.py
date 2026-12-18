"""Linha de comando do RetroFlash 360.

  retroflash analisar  ARQUIVO.bin [--biblioteca PASTA]
  retroflash chave-kv  KV_dec.bin | KV_en.bin | nand.bin [--cpukey HEX] [--salvar key.bin]
  retroflash casar     --destino STOCK.bin (--chave HEX | --chave-de ARQ) --saida NOVO.bin
                       [--origem DUMP_ORIGINAL.bin --identidade] [--biblioteca PASTA]
  retroflash detectar  [--simular PASTA_COM_Identify.bin_E_Inquiry.bin]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .biblioteca import Biblioteca
from .casar import ErroCasar, casa_chave
from .firmware import analisa, strings_identidade
from .keyvault import ErroKV, extrai_dvd_key, le_cpu_key
from .util import hexa


def _bib(args) -> Biblioteca | None:
    if getattr(args, "biblioteca", None):
        b = Biblioteca.da_pasta(args.biblioteca)
        print(f"[biblioteca: {b.arquivos} firmwares de referência]")
        return b
    return None


def cmd_analisar(args) -> int:
    bib = _bib(args)
    for nome in args.arquivos:
        img = Path(nome).read_bytes()
        fw = analisa(img, bib)
        print(f"\n=== {nome}")
        print(fw.resumo())
        for k, v in strings_identidade(img, fw).items():
            print(f"{k:14}: {v}")
    return 0


def cmd_chave_kv(args) -> int:
    cpu = le_cpu_key(args.cpukey) if args.cpukey else None
    res = extrai_dvd_key(Path(args.arquivo).read_bytes(), cpu)
    print(f"Serial do console: {res.serial_console}")
    print(f"DVD key ..........: {hexa(res.dvd_key)}")
    if args.salvar:
        Path(args.salvar).write_bytes(res.dvd_key)
        print(f"Chave salva em {args.salvar}")
    return 0


def _chave(args, bib) -> bytes:
    if args.chave:
        return bytes.fromhex(args.chave.replace(" ", ""))
    dados = Path(args.chave_de).read_bytes()
    if len(dados) == 16:                        # key.bin
        return dados
    if len(dados) == 0x40000:                   # dump/dummy de leitor
        fw = analisa(dados, bib)
        if fw.chave is None or fw.chave_situacao != "ok":
            raise ErroCasar(f"Não deu para ler a chave de {args.chave_de}: {fw.chave_situacao}")
        return fw.chave
    cpu = le_cpu_key(args.cpukey) if args.cpukey else None
    return extrai_dvd_key(dados, cpu).dvd_key   # KV ou NAND


def cmd_casar(args) -> int:
    bib = _bib(args)
    chave = _chave(args, bib)
    destino = Path(args.destino).read_bytes()
    origem = Path(args.origem).read_bytes() if args.origem else None
    nova, fw = casa_chave(destino, chave, bib, origem, args.identidade)
    Path(args.saida).write_bytes(nova)
    print(fw.resumo())
    print(f"\nImagem casada salva em {args.saida} (chave conferida).")
    return 0


def cmd_detectar(args) -> int:
    from .ata import detecta
    from .transporte.x360usb import X360USBPro
    if args.simular:
        from .transporte.simulado import CanalSimulado, LeitorSimulado
        p = Path(args.simular)
        leitor = LeitorSimulado((p / "Identify.bin").read_bytes(), (p / "Inquiry.bin").read_bytes())
        porta = X360USBPro(CanalSimulado(leitor))
        print("[modo simulado]")
    else:
        porta = X360USBPro()
    with porta:
        print(detecta(porta).resumo())
    return 0


def cmd_dump(args) -> int:
    from .mtk import dump_seguro
    from .transporte.x360usb import X360USBPro
    bib = _bib(args)

    def prog(a, t):
        if a % 64 == 0 or a == t:
            print(f"\r  {a * 100 // t:3d}%", end="", flush=True)
    with X360USBPro() as porta:
        img, info = dump_seguro(porta, prog, print, args.leituras)
    print()
    print(info.resumo())
    Path(args.saida).write_bytes(img)
    print(f"Dump salvo em {args.saida}")
    print(analisa(img, bib).resumo())
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="retroflash", description=f"RetroFlash 360 v{__version__} — "
                                 "leitores de Xbox 360 (Retrogames Patos de Minas)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analisar", help="identifica firmware e mostra a chave")
    a.add_argument("arquivos", nargs="+")
    a.add_argument("--biblioteca", help="pasta com firmwares stock (ex.: JungleFlasher/Stock firmware)")
    a.set_defaults(f=cmd_analisar)

    k = sub.add_parser("chave-kv", help="tira a DVD key do KV ou da NAND do console")
    k.add_argument("arquivo")
    k.add_argument("--cpukey")
    k.add_argument("--salvar")
    k.set_defaults(f=cmd_chave_kv)

    c = sub.add_parser("casar", help="grava a chave do console num firmware stock")
    c.add_argument("--destino", required=True)
    g = c.add_mutually_exclusive_group(required=True)
    g.add_argument("--chave", help="32 caracteres hexa")
    g.add_argument("--chave-de", help="key.bin, dump/dummy do leitor, KV ou NAND")
    c.add_argument("--cpukey")
    c.add_argument("--origem")
    c.add_argument("--identidade", action="store_true", help="copia INQUIRY/IDENTIFY/serial da origem")
    c.add_argument("--saida", required=True)
    c.add_argument("--biblioteca")
    c.set_defaults(f=cmd_casar)

    d = sub.add_parser("detectar", help="identifica o leitor ligado no X360USB PRO")
    d.add_argument("--simular", help="pasta com Identify.bin e Inquiry.bin para simular um leitor")
    d.set_defaults(f=cmd_detectar)

    du = sub.add_parser("dump", help="lê a flash do leitor (Lite-On Phat) pelo X360USB PRO — só leitura")
    du.add_argument("--saida", required=True)
    du.add_argument("--leituras", type=int, default=2, help="leituras comparadas (padrão 2)")
    du.add_argument("--biblioteca")
    du.set_defaults(f=cmd_dump)

    args = ap.parse_args(argv)
    try:
        return args.f(args)
    except (ErroKV, ErroCasar, OSError, ValueError) as e:
        print(f"ERRO: {e}", file=sys.stderr)
        return 1
    except Exception as e:  # erros do adaptador/leitor
        print(f"ERRO: {type(e).__name__}: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
