"""Biblioteca de firmwares de referência (os "stock" que você já tem).

O programa não traz nenhum firmware embutido. Ele lê a SUA pasta (por exemplo,
"JungleFlasher/Stock firmware") e monta duas coisas com ela:

1. Assinaturas dos Lite-On: as imagens Lite-On são embaralhadas, então o modelo
   é reconhecido pelos 256 bytes de código em 0x14000 e 0x14100, que são iguais em
   todo leitor da mesma versão (o JungleFlasher faz igual, com tabelas fixas).
2. MD5 de cada arquivo, para dizer quando uma imagem é idêntica a um stock.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from .util import TAMANHO_FIRMWARE, procura_inquiry

# Nome do arquivo stock -> (família, modelo)
_NOMES_LITEON = [
    (r"74850C", "Lite-On DG-16D2S (Phat)", "DG-16D2S 74850C"),
    (r"83850C", "Lite-On DG-16D2S (Phat)", "DG-16D2S 83850C"),
    (r"93450C", "Lite-On DG-16D2S (Phat)", "DG-16D2S 93450C"),
    (r"02510C", "Lite-On DG-16D2S (Phat)", "DG-16D2S 02510C"),
    (r"9504", "Lite-On DG-16D4S (Slim)", "DG-16D4S 9504"),
    (r"0225", "Lite-On DG-16D4S (Slim)", "DG-16D4S 0225"),
    (r"0272", "Lite-On DG-16D4S (Slim)", "DG-16D4S 0272"),
    (r"0401", "Lite-On DG-16D4S (Slim)", "DG-16D4S 0401"),
    (r"1071", "Lite-On DG-16D4S (Slim)", "DG-16D4S 1071"),
    (r"1175", "Lite-On DG-16D5S (Slim)", "DG-16D5S 1175"),
    (r"1532", "Lite-On DG-16D5S (Slim)", "DG-16D5S 1532"),
]


@dataclass(frozen=True)
class Referencia:
    arquivo: str
    familia: str
    modelo: str


def _md5(b: bytes) -> str:
    return hashlib.md5(b).hexdigest()


def _ltu(nome: str) -> tuple[str, str] | None:
    """LTU2-0500-v1.0.bin -> ("Lite-On LTU2", "LTU2 0500"); LTU-hit0500.bin -> ("Lite-On LTU", "LTU 0500")."""
    base = Path(nome).stem.upper()
    m = re.match(r"LTU2-(?:HIT)?(\d{4})", base)
    if m:
        return "Lite-On LTU2", f"LTU2 {m.group(1)}"
    m = re.match(r"LTU-(?:HIT)?(\d{4})", base)
    if m:
        return "Lite-On LTU", f"LTU {m.group(1)}"
    return None


def _parece_cfw(nome: str) -> bool:
    base = Path(nome).stem.upper()
    return base.startswith(("LT", "IX", "CFW")) or "LTPLUS" in base or "LTU" in base


class Biblioteca:
    def __init__(self) -> None:
        self._assinaturas: dict[tuple[int, str], list[Referencia]] = {}
        self._md5: dict[str, str] = {}
        self._imagens: dict[str, bytes] = {}
        self._stocks: list[tuple[str, str, str, bytes]] = []   # (familia, modelo, nome, imagem)
        self.arquivos = 0

    @classmethod
    def da_pasta(cls, pasta: str | Path) -> "Biblioteca":
        bib = cls()
        for p in sorted(Path(pasta).rglob("*")):
            if p.is_file() and p.suffix.lower() == ".bin" and p.stat().st_size == TAMANHO_FIRMWARE:
                bib.adiciona(p.read_bytes(), str(p.relative_to(pasta)))
        return bib

    def adiciona(self, img: bytes, nome: str) -> None:
        self.arquivos += 1
        self._md5.setdefault(_md5(img), nome)
        if procura_inquiry(img, 0x2000, 0x3000) >= 0:
            # texto puro: guarda como stock (se não for CFW) para o "Target automático"
            if not _parece_cfw(nome):
                from .firmware import analisa
                fw = analisa(img)
                if fw.pode_gravar and fw.offset_chave is not None:
                    self._stocks.append((fw.familia, fw.modelo, nome, img))
            return
        base = Path(nome).stem
        achado = _ltu(nome)
        if achado is None and not _parece_cfw(nome):
            from .slim import revisao_d4s
            rev = revisao_d4s(img)
            if rev:
                achado = ("Lite-On DG-16D4S (Slim)", f"DG-16D4S {rev}")
        if achado is None and not _parece_cfw(nome):
            for padrao, familia, modelo in _NOMES_LITEON:
                if re.search(padrao, base, re.I):
                    achado = (familia, modelo)
                    break
        if achado is None:
            return
        familia, modelo = achado
        ref = Referencia(nome, familia, modelo)
        self._imagens[nome] = img
        self._stocks.append((familia, modelo, nome, img))
        for off in (0x14000, 0x14100):
            self._assinaturas.setdefault((off, _md5(img[off:off + 0x100])), []).append(ref)

    def liteon_por_assinatura(self, img: bytes) -> Referencia | None:
        """Referência Lite-On cujas assinaturas (0x14000 e 0x14100) batem; havendo várias
        (as LTU2 0500/0502/1175 têm o mesmo código ali), a mais parecida com a imagem."""
        a = self._assinaturas.get((0x14000, _md5(img[0x14000:0x14100])), [])
        b = self._assinaturas.get((0x14100, _md5(img[0x14100:0x14200])), [])
        cand = [r for r in a if r in b]
        if not cand:
            return None
        return min(cand, key=lambda r: sum(x != y for x, y in zip(self._imagens[r.arquivo], img)))

    def diferencas_fora_da_chave(self, img: bytes, ref: Referencia, setor: int) -> int:
        """Quantos bytes diferem do stock de referência, ignorando os 16 bytes da chave."""
        from .firmware import LITEON_POSICOES_CHAVE
        base = self._imagens[ref.arquivo]
        ignorar = {setor + p for p in LITEON_POSICOES_CHAVE}
        return sum(1 for i, (a, b) in enumerate(zip(img, base)) if a != b and i not in ignorar)

    def melhor_stock(self, familia: str, modelo: str, img_origem: bytes) -> tuple[str, bytes] | None:
        """Stock do mesmo modelo mais parecido com o dump de origem (menos bytes diferentes)."""
        cand = [(n, i) for f, m, n, i in self._stocks if f == familia and m == modelo]
        if not cand:
            return None
        return min(cand, key=lambda c: sum(a != b for a, b in zip(c[1], img_origem)))

    def identico(self, img: bytes) -> str | None:
        return self._md5.get(_md5(img))
