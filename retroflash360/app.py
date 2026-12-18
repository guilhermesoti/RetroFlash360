"""RetroFlash 360 — programa principal (janela moderna com WebView2 do Windows 11).

A interface é HTML (pasta ui/) mostrada pelo WebView2, que já vem no Windows 11.
O Python faz o trabalho; o JavaScript só chama os métodos da classe Api.
"""

from __future__ import annotations

import json
import sys
import threading
import traceback
from pathlib import Path

from . import __version__
from .biblioteca import Biblioteca
from .casar import casa_chave
from .firmware import analisa, strings_identidade
from .keyvault import extrai_dvd_key, le_cpu_key
from .util import hexa

CONFIG = Path.home() / ".retroflash360.json"


def pasta_recursos() -> Path:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / "ui" if (base / "ui").exists() else base / "retroflash360" / "ui"


def _fw_dict(nome: str, img: bytes, fw) -> dict:
    return {
        "nome": nome, "familia": fw.familia, "modelo": fw.modelo, "versao": fw.versao,
        "chave": fw.chave_hex, "situacao": fw.chave_situacao,
        "local": (f"0x{fw.offset_chave:05X}" + (" (espalhada)" if fw.chave_espalhada else ""))
        if fw.offset_chave is not None else "—",
        "checksum": None if fw.checksum_ok is None else ("OK" if fw.checksum_ok else "ERRADO"),
        "identico": fw.stock_identico, "gravavel": fw.pode_gravar, "avisos": fw.avisos,
        "identidade": strings_identidade(img, fw),
    }


class Api:
    def __init__(self) -> None:
        self.janela = None
        self.cfg = self._carrega_cfg()
        self.bib: Biblioteca | None = None
        self.chave: bytes | None = None
        self.origem_chave = ""
        self._ocupado = threading.Lock()
        if self.cfg.get("biblioteca") and Path(self.cfg["biblioteca"]).is_dir():
            self.bib = Biblioteca.da_pasta(self.cfg["biblioteca"])

    # -- utilidades ---------------------------------------------------------
    @staticmethod
    def _carrega_cfg() -> dict:
        try:
            return json.loads(CONFIG.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def _salva_cfg(self) -> None:
        try:
            CONFIG.write_text(json.dumps(self.cfg, indent=2), encoding="utf-8")
        except OSError:
            pass

    def _js(self, funcao: str, *args) -> None:
        if self.janela is not None:
            self.janela.evaluate_js(f"{funcao}({','.join(json.dumps(a) for a in args)})")

    def _log(self, texto: str, tipo: str = "info") -> None:
        self._js("log", texto, tipo)

    def _abrir(self, titulo: str, varios: bool = False, filtro=("Binários (*.bin)", "Todos (*.*)")):
        import webview
        r = self.janela.create_file_dialog(webview.OPEN_DIALOG, allow_multiple=varios, file_types=filtro)
        return list(r) if r else []

    def _salvar(self, nome: str) -> str | None:
        import webview
        r = self.janela.create_file_dialog(webview.SAVE_DIALOG, save_filename=nome,
                                           directory=self.cfg.get("pasta_saida", ""))
        if not r:
            return None
        caminho = r if isinstance(r, str) else r[0]
        self.cfg["pasta_saida"] = str(Path(caminho).parent)
        self._salva_cfg()
        return caminho

    def _seguro(self, f):
        try:
            return {"ok": True, **(f() or {})}
        except Exception as e:  # noqa: BLE001
            self._log(f"{e}", "erro")
            return {"ok": False, "erro": str(e), "detalhe": traceback.format_exc(limit=3)}

    def _define_chave(self, chave: bytes, origem: str) -> None:
        self.chave, self.origem_chave = chave, origem
        self._js("atualizaChave", hexa(chave), origem)

    # -- chamadas da interface ------------------------------------------------
    def estado(self) -> dict:
        return {"versao": __version__, "biblioteca": self.cfg.get("biblioteca", ""),
                "arquivos": self.bib.arquivos if self.bib else 0,
                "chave": hexa(self.chave) if self.chave else "", "origem": self.origem_chave}

    def escolher_biblioteca(self) -> dict:
        def f():
            import webview
            r = self.janela.create_file_dialog(webview.FOLDER_DIALOG)
            if not r:
                return {"cancelado": True}
            pasta = r[0]
            self.bib = Biblioteca.da_pasta(pasta)
            self.cfg["biblioteca"] = pasta
            self._salva_cfg()
            self._log(f"Biblioteca carregada: {self.bib.arquivos} firmwares de referência.", "ok")
            return self.estado()
        return self._seguro(f)

    def analisar(self) -> dict:
        def f():
            itens = []
            for nome in self._abrir("Firmware ou dump", varios=True):
                img = Path(nome).read_bytes()
                fw = analisa(img, self.bib)
                itens.append(_fw_dict(Path(nome).name, img, fw))
                if fw.chave is not None and fw.chave_situacao == "ok":
                    self._define_chave(fw.chave, Path(nome).name)
            return {"itens": itens}
        return self._seguro(f)

    def chave_kv(self, cpu_txt: str) -> dict:
        def f():
            arqs = self._abrir("KV ou NAND")
            if not arqs:
                return {"cancelado": True}
            cpu = le_cpu_key(cpu_txt) if cpu_txt.strip() else None
            res = extrai_dvd_key(Path(arqs[0]).read_bytes(), cpu)
            self._define_chave(res.dvd_key, f"KV do console {res.serial_console}")
            self._log(f"Console {res.serial_console}: DVD key {hexa(res.dvd_key)}", "ok")
            return {"serial": res.serial_console, "chave": hexa(res.dvd_key)}
        return self._seguro(f)

    def definir_chave(self, texto: str) -> dict:
        def f():
            chave = bytes.fromhex(texto.replace(" ", ""))
            if len(chave) != 16:
                raise ValueError("A chave tem 32 caracteres hexadecimais.")
            self._define_chave(chave, "digitada")
            return {}
        return self._seguro(f)

    def casar(self) -> dict:
        def f():
            if self.chave is None:
                raise ValueError("Carregue a chave primeiro (dump, Dummy, KV ou digitada).")
            arqs = self._abrir("Firmware STOCK do leitor de troca")
            if not arqs:
                return {"cancelado": True}
            nova, fw = casa_chave(Path(arqs[0]).read_bytes(), self.chave, self.bib)
            saida = self._salvar(f"casado_{hexa(self.chave)[:8]}_{Path(arqs[0]).name}")
            if not saida:
                return {"cancelado": True}
            Path(saida).write_bytes(nova)
            self._log(f"Imagem casada salva em {saida}", "ok")
            return {"saida": saida, "fw": _fw_dict(Path(saida).name, nova, fw)}
        return self._seguro(f)

    def detectar(self) -> dict:
        def f():
            from .ata import detecta
            from .transporte.x360usb import X360USBPro
            with self._ocupado, X360USBPro() as porta:
                info = detecta(porta)
            self._log(f"Leitor: {info.familia} — {info.modelo} fw {info.firmware}", "ok")
            return {"familia": info.familia, "modelo": info.modelo, "firmware": info.firmware,
                    "serial": info.serial, "inquiry": f"{info.fabricante} {info.produto} {info.revisao}"}
        return self._seguro(f)

    def dump(self, leituras: int = 2) -> dict:
        def f():
            from .mtk import dump_seguro
            from .transporte.x360usb import X360USBPro
            if not self._ocupado.acquire(blocking=False):
                raise RuntimeError("Já existe uma operação em andamento.")
            try:
                with X360USBPro() as porta:
                    img, info = dump_seguro(porta, lambda a, t: self._js("progresso", a, t),
                                            lambda m: self._log(m, "aviso"), int(leituras))
            finally:
                self._ocupado.release()
            self._log(info.resumo().replace("\n", " · "), "ok")
            fw = analisa(img, self.bib)
            if fw.chave is not None and fw.chave_situacao == "ok":
                self._define_chave(fw.chave, "dump do leitor")
            saida = self._salvar("dump_leitor.bin")
            if saida:
                Path(saida).write_bytes(img)
                self._log(f"Dump salvo em {saida}", "ok")
            return {"fw": _fw_dict("dump do leitor", img, fw), "saida": saida}
        return self._seguro(f)


def main() -> None:
    import webview
    api = Api()
    janela = webview.create_window("RetroFlash 360 — Retrogames Patos de Minas",
                                   str(pasta_recursos() / "index.html"), js_api=api,
                                   width=1180, height=760, min_size=(960, 620),
                                   background_color="#0f1115")
    api.janela = janela
    webview.start()


if __name__ == "__main__":
    main()
