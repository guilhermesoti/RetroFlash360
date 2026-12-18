"""RetroFlash 360 — programa principal, no formato do JungleFlasher.

Abas: DVDKey 32 · FirmwareTool 32 (Source/Target/Spoof) · MTK Flash 32 · Opções.
A interface é HTML (pasta ui/) mostrada pelo WebView2 do Windows; o Python faz o trabalho.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import json
import re
import sys
import threading
import traceback
from pathlib import Path

from . import __version__
from .biblioteca import Biblioteca
from .casar import casa_chave, casa_ltu2
from .firmware import analisa, strings_identidade
from .keyvault import extrai_dvd_key, le_cpu_key, osig_do_kv
from .util import hexa

CONFIG = Path.home() / ".retroflash360.json"
PHAT_DUMMY = {"7485": "74850C", "8385": "83850C", "9345": "93450C", "0251": "02510C"}


def pasta_recursos() -> Path:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / "ui" if (base / "ui").exists() else base / "retroflash360" / "ui"


class Slot:
    """Um buffer do FirmwareTool 32 (Source ou Target)."""

    def __init__(self) -> None:
        self.nome = ""
        self.img: bytes | None = None
        self.fw = None
        self.chave_externa: bytes | None = None   # Source vindo do KV (sem imagem)
        self.spoofado = False

    @property
    def chave(self) -> bytes | None:
        if self.chave_externa is not None:
            return self.chave_externa
        if self.fw is not None and self.fw.chave is not None and self.fw.chave_situacao == "ok":
            return self.fw.chave
        return None

    def carrega(self, nome: str, img: bytes, bib) -> None:
        self.nome, self.img, self.fw = nome, img, analisa(img, bib)
        self.chave_externa, self.spoofado = None, False

    def resumo(self) -> dict:
        if self.img is None and self.chave_externa is None:
            return {"vazio": True}
        fw = self.fw
        ident = strings_identidade(self.img, fw) if self.img is not None else {}
        return {
            "vazio": False, "nome": self.nome,
            "familia": fw.familia if fw else "Chave do console (KV)",
            "modelo": fw.modelo if fw else "—", "versao": fw.versao if fw else "—",
            "chave": hexa(self.chave) if self.chave else (fw.chave_hex if fw else "—"),
            "situacao": "ok" if self.chave else (fw.chave_situacao if fw else ""),
            "inquiry": ident.get("inquiry", "—"),
            "identify": " / ".join(v for k, v in ident.items() if k.startswith("identify") and v) or "—",
            "checksum": None if not fw or fw.checksum_ok is None else ("OK" if fw.checksum_ok else "ERRADO"),
            "gravavel": bool(fw and fw.pode_gravar), "spoofado": self.spoofado,
            "avisos": fw.avisos if fw else [],
        }


def _ck3i_padrao():
    from .transporte.ck3i import CK3i
    return CK3i()


def _porta_padrao():
    from .transporte.x360usb import X360USBPro
    return X360USBPro()


class Api:
    def __init__(self) -> None:
        self.janela = None
        self.cfg = self._carrega_cfg()
        self.bib: Biblioteca | None = None
        self.source, self.target = Slot(), Slot()
        self.info_flash = None
        self.pasta_job: Path | None = None
        self._ocupado = threading.Lock()
        self.fabrica_porta = _porta_padrao
        self.fabrica_ck3i = _ck3i_padrao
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
        if self.pasta_job is not None:
            try:
                with open(self.pasta_job / "registro.txt", "a", encoding="utf-8") as f:
                    f.write(f"{dt.datetime.now():%Y-%m-%d %H:%M:%S} [{tipo}] {texto}\n")
            except OSError:
                pass

    def _abrir(self, varios: bool = False) -> list[str]:
        import webview
        r = self.janela.create_file_dialog(webview.OPEN_DIALOG, allow_multiple=varios,
                                           directory=self.cfg.get("pasta_trabalho", ""),
                                           file_types=("Firmware (*.bin)", "Todos (*.*)"))
        return list(r) if r else []

    def _salvar(self, nome: str) -> str | None:
        import webview
        r = self.janela.create_file_dialog(webview.SAVE_DIALOG, save_filename=nome,
                                           directory=self.cfg.get("pasta_trabalho", ""))
        if not r:
            return None
        return r if isinstance(r, str) else r[0]

    def _seguro(self, f):
        try:
            return {"ok": True, **(f() or {}), "estado": self.estado()}
        except Exception as e:  # noqa: BLE001
            self._log(str(e), "erro")
            return {"ok": False, "erro": str(e), "detalhe": traceback.format_exc(limit=3),
                    "estado": self.estado()}

    @contextlib.contextmanager
    def _operacao(self):
        """Uma operação por vez no adaptador; abre e fecha o X360USB PRO."""
        if not self._ocupado.acquire(blocking=False):
            raise RuntimeError("Já existe uma operação em andamento no leitor.")
        try:
            with self.fabrica_porta() as porta:
                yield porta
        finally:
            self._ocupado.release()

    def _pasta_trabalho(self) -> Path:
        p = Path(self.cfg.get("pasta_trabalho") or (Path.home() / "Documents" / "RetroFlash360"))
        p.mkdir(parents=True, exist_ok=True)
        return p

    def _nova_pasta_job(self, fw, img: bytes) -> Path:
        serial = strings_identidade(img, fw).get("identify_serial", "") or "sem-serial"
        modelo = re.sub(r"[^\w.-]+", "_", f"{fw.modelo}".strip()) or "leitor"
        nome = f"{dt.datetime.now():%Y-%m-%d_%H%M}_{modelo}_{re.sub(r'[^\w-]+', '', serial)}"
        p = self._pasta_trabalho() / nome
        p.mkdir(parents=True, exist_ok=True)
        return p

    def _proximo_passo(self) -> str:
        if self.source.chave is None:
            return "Leia o leitor original (MTK Flash 32 → Read) ou carregue a chave (DVDKey 32 / Source)."
        fs = self.source.fw
        if (fs is not None and fs.familia.startswith("Dummy") and "DG-16D4S" in fs.modelo
                and not self.target.spoofado):
            return ("SlimKey pronto. Destrave a placa (PCB desbloqueada), carregue como Target o firmware "
                    "D4S stock da MESMA revisão, clique em 'Spoof' e depois MTK Flash 32 → Write.")
        if self.source.fw is not None and "LTU" in self.source.fw.familia and not self.target.spoofado:
            return ("LTU2: backup feito. Para casar com um console use 'Key C/R (LTU2)' e escolha a pasta "
                    "Extracts-<serial> do J-Runner (key.bin + C-R.bin); para regravar o mesmo use 'Restaurar backup'.")
        if self.target.img is None:
            return "Carregue o Target: 'Target automático' pega o stock do modelo na biblioteca."
        if not self.target.spoofado and self.target.chave != self.source.chave:
            return "Clique em 'Spoof Source → Target' para colocar a chave no Target."
        return "Target pronto: MTK Flash 32 → Write (Lite-On Erase antes, se for Lite-On stock)."

    # -- estado -------------------------------------------------------------
    def estado(self) -> dict:
        return {
            "versao": __version__,
            "pasta_trabalho": str(self._pasta_trabalho()),
            "biblioteca": self.cfg.get("biblioteca", ""),
            "arquivos": self.bib.arquivos if self.bib else 0,
            "source": self.source.resumo(), "target": self.target.resumo(),
            "flash": self.info_flash, "proximo": self._proximo_passo(),
            "job": str(self.pasta_job) if self.pasta_job else "",
            "ck3i": self.cfg.get("usar_ck3i") is not False,
        }

    # -- CK3i ---------------------------------------------------------------
    def _ck3i(self):
        """CK3i para a intro: sempre que estiver ligado na USB, a menos que o usuário tenha desmarcado."""
        if self.cfg.get("usar_ck3i") is False:
            return None
        try:
            return self.fabrica_ck3i()
        except Exception:  # noqa: BLE001  (sem CK3i: intro manual)
            if self.cfg.get("usar_ck3i"):
                self._log("CK3i não encontrado: a intro vai pedir o desliga/liga manual.", "aviso")
            return None

    def usar_ck3i(self, ligado: bool) -> dict:
        self.cfg["usar_ck3i"] = bool(ligado)
        self._salva_cfg()
        self._log("CK3i " + ("LIGADO: a chave do PRO2 deve estar em 'CK3'." if ligado else "desligado."), "ok")
        return self._seguro(lambda: {})

    def ck3i_energia(self, ligar: bool) -> dict:
        def f():
            k = self.fabrica_ck3i()
            k._bit_reg1(0x20, True)
            (k.liga if ligar else k.desliga)()
            self._log(f"CK3i: drive {'LIGADO' if ligar else 'DESLIGADO'}.", "ok")
            return {}
        return self._seguro(f)

    def escolher_pasta(self, qual: str) -> dict:
        def f():
            import webview
            r = self.janela.create_file_dialog(webview.FOLDER_DIALOG)
            if not r:
                return {}
            self.cfg[qual] = r[0]
            self._salva_cfg()
            if qual == "biblioteca":
                self.bib = Biblioteca.da_pasta(r[0])
                self._log(f"Biblioteca: {self.bib.arquivos} firmwares de referência.", "ok")
            return {}
        return self._seguro(f)

    # -- FirmwareTool 32 ----------------------------------------------------
    def abrir(self, qual: str) -> dict:
        def f():
            arqs = self._abrir()
            if not arqs:
                return {}
            slot = self.source if qual == "source" else self.target
            slot.carrega(Path(arqs[0]).name, Path(arqs[0]).read_bytes(), self.bib)
            self._log(f"{qual.capitalize()}: {slot.fw.familia} {slot.fw.modelo} — chave {slot.fw.chave_hex}",
                      "ok" if slot.fw.chave_situacao == "ok" else "aviso")
            return {}
        return self._seguro(f)

    def target_automatico(self) -> dict:
        def f():
            self._carrega_target_auto()
            return {}
        return self._seguro(f)

    def _carrega_target_auto(self) -> None:
        if self.bib is None:
            raise ValueError("Escolha a pasta de firmwares stock (Opções) para o Target automático.")
        fw, img = self.source.fw, self.source.img
        if fw is None or img is None:
            raise ValueError("Carregue o Source primeiro.")
        familia, modelo = fw.familia, fw.modelo
        if familia.startswith("Dummy"):
            m = re.search(r"(DG-16D\dS)\s+(\w{4})", fw.modelo)
            if m:
                ver = PHAT_DUMMY.get(m.group(2), m.group(2))
                tipo = "Phat" if m.group(1) == "DG-16D2S" else "Slim"
                familia, modelo = f"Lite-On {m.group(1)} ({tipo})", f"{m.group(1)} {ver}"
        achado = self.bib.melhor_stock(familia, modelo, img)
        if not achado:
            raise ValueError(f"Não achei stock de {modelo} na biblioteca.")
        nome, stock = achado
        self.target.carrega(Path(nome).name, stock, self.bib)
        self._log(f"Target automático: {nome}", "ok")

    def spoof(self) -> dict:
        def f():
            chave = self.source.chave
            if chave is None:
                raise ValueError("O Source não tem chave válida.")
            if self.target.img is None:
                raise ValueError("Carregue o Target.")
            from . import slim
            src = self.source
            if (src.img is not None and src.fw is not None and src.fw.familia.startswith("Dummy")
                    and "DG-16D4S" in src.fw.modelo and slim.revisao_d4s(self.target.img)):
                nova, notas = slim.casa_slim(self.target.img, src.img)
                for n in notas:
                    self._log(n, "info")
            else:
                nova, _ = casa_chave(self.target.img, chave, self.bib)
            nome = self.target.nome
            self.target.carrega(nome, nova, self.bib)
            self.target.spoofado = True
            self._log(f"Spoof feito: chave {hexa(chave)} no Target ({nome}) — conferida.", "ok")
            if self.pasta_job:
                (self.pasta_job / f"target_spoof_{nome}").write_bytes(nova)
            return {}
        return self._seguro(f)

    def restaurar_backup(self) -> dict:
        """Target = o próprio dump do Source (para regravar o mesmo drive)."""
        def f():
            if self.source.img is None or not self.source.fw.pode_gravar:
                raise ValueError("O Source não tem um dump gravável.")
            self.target.carrega(f"restaurar_{self.source.nome}", self.source.img, self.bib)
            self.target.spoofado = True
            self._log("Target = backup do Source (restaurar o mesmo drive).", "ok")
            return {}
        return self._seguro(f)

    def key_cr(self, pasta: str | None = None) -> dict:
        """Key C/R (LTU2): pasta de extração do J-Runner (key.bin + C-R.bin) -> Target casado,
        usando como base o backup da própria placa (Source)."""
        def f():
            nonlocal pasta
            if pasta is None:
                import webview
                r = self.janela.create_file_dialog(webview.FOLDER_DIALOG)
                if not r:
                    return {}
                pasta = r[0]
            p = Path(pasta)
            if self.source.img is None or self.source.fw.familia != "Lite-On LTU2":
                raise ValueError("Faça primeiro o Read (backup) da placa LTU2: ela é a base do Key C/R.")
            arq_chave, arq_cr = p / "key.bin", p / "C-R.bin"
            if not arq_chave.exists() or not arq_cr.exists():
                raise ValueError(f"Não achei key.bin e C-R.bin em {p} (pasta Extracts-<serial> do J-Runner).")
            chave = arq_chave.read_bytes()[:16]
            kv = p / "KV_dec.bin"
            base, osig = self.source.img, None
            if kv.exists():
                kv_dec = kv.read_bytes()
                res = extrai_dvd_key(kv_dec)
                if res.dvd_key != chave:
                    raise ValueError("key.bin não bate com o KV_dec.bin da mesma pasta. Confira os arquivos.")
                self._log(f"Chave conferida com o KV do console {res.serial_console}.", "ok")
                osig = osig_do_kv(kv_dec)
            if osig:
                base = self._base_ltu2_para(osig) or base
            nova, fw = casa_ltu2(base, chave, arq_cr.read_bytes(), self.bib)
            nome = f"keycr_{p.name}.bin"
            self.target.carrega(nome, nova, self.bib)
            self.target.spoofado = True
            if self.pasta_job:
                (self.pasta_job / nome).write_bytes(nova)
            self._log(f"Key C/R pronto: chave {hexa(chave)} + C-R.bin de {p.name} no Target.", "ok")
            return {}
        return self._seguro(f)

    def _base_ltu2_para(self, osig: str) -> bytes | None:
        """Base LTU2 do mesmo modelo do leitor original (Osig do KV), se a placa não tiver dados próprios."""
        from .casar import CR_OFFSET, CR_TAMANHO
        from .firmware import LITEON_POSICOES_CHAVE
        self._log(f"Leitor original do console (Osig no KV): {osig}", "info")
        versao = osig.split()[-1]
        if self.bib is None:
            return None
        cand = [(n, i) for f, m, n, i in self.bib._stocks if f == "Lite-On LTU2" and m == f"LTU2 {versao}"]
        if not cand:
            self._log(f"Não há LTU2-{versao} na biblioteca: a placa continua como {self.source.fw.modelo}.", "aviso")
            return None
        nome, img = cand[0]
        if self.source.fw.modelo == f"LTU2 {versao}":
            return None                                   # já é o modelo certo: usa o próprio backup
        atual = [i for f, m, n, i in self.bib._stocks if f == "Lite-On LTU2" and m == self.source.fw.modelo]
        ignorar = set(range(CR_OFFSET, CR_OFFSET + CR_TAMANHO)) | {
            self.source.fw.offset_chave + q for q in LITEON_POSICOES_CHAVE}
        if not atual or any(a != b for k, (a, b) in enumerate(zip(atual[0], self.source.img)) if k not in ignorar):
            self._log("A placa tem dados próprios no firmware: mantenho a base atual (não troco o modelo).", "aviso")
            return None
        self._log(f"Base trocada para {nome}: a placa vai se apresentar como {osig}.", "ok")
        return img

    def salvar_target(self) -> dict:
        def f():
            if self.target.img is None:
                raise ValueError("Target vazio.")
            saida = self._salvar(f"spoof_{self.target.nome}")
            if saida:
                Path(saida).write_bytes(self.target.img)
                self._log(f"Target salvo em {saida}", "ok")
            return {}
        return self._seguro(f)

    def limpar(self, qual: str) -> dict:
        if qual == "source":
            self.source = Slot()
        else:
            self.target = Slot()
        return self._seguro(lambda: {})

    # -- DVDKey 32 ----------------------------------------------------------
    def chave_kv(self, cpu_txt: str) -> dict:
        def f():
            arqs = self._abrir()
            if not arqs:
                return {}
            cpu = le_cpu_key(cpu_txt) if cpu_txt.strip() else None
            res = extrai_dvd_key(Path(arqs[0]).read_bytes(), cpu)
            self.source = Slot()
            self.source.nome, self.source.chave_externa = f"KV do console {res.serial_console}", res.dvd_key
            self._log(f"Console {res.serial_console}: DVD key {hexa(res.dvd_key)} → Source", "ok")
            return {}
        return self._seguro(f)

    def chave_manual(self, texto: str) -> dict:
        def f():
            chave = bytes.fromhex(texto.replace(" ", ""))
            if len(chave) != 16:
                raise ValueError("A chave tem 32 caracteres hexadecimais.")
            self.source = Slot()
            self.source.nome, self.source.chave_externa = "chave digitada", chave
            self._log(f"Chave {hexa(chave)} → Source", "ok")
            return {}
        return self._seguro(f)

    # -- SlimKey (Lite-On Slim stock) ---------------------------------------
    def slimkey(self) -> dict:
        """Lê a chave de um DG-16D4S/D5S STOCK (não grava nada no drive) e gera o Dummy.bin."""
        def f():
            from .slim import extrai_slimkey
            self._log("SlimKey: lendo INQUIRY/IDENTIFY, Unlock, intro vendor e chave...", "info")
            with self._operacao() as porta:
                r = extrai_slimkey(porta, ck3i=self._ck3i(), aviso=lambda m: self._log(m, "info"),
                                   progresso=lambda a, t: self._js("progresso", a, t))
            barras = re.sub(r"[^\w-]+", "", r.inquiry[96:116].decode("latin-1").strip()) or "sem-serial"
            modelo = re.sub(r"[^\w.-]+", "_", " ".join(r.modelo.split()[1:]))
            self.pasta_job = self._pasta_trabalho() / f"{dt.datetime.now():%Y-%m-%d_%H%M}_SlimKey_{modelo}_{barras}"
            self.pasta_job.mkdir(parents=True, exist_ok=True)
            for nome, dados in r.arquivos().items():
                (self.pasta_job / nome).write_bytes(dados)
            for a in r.avisos:
                self._log(a, "aviso")
            self.source.carrega("Dummy.bin", r.dummy, self.bib)
            self._log(f"SlimKey OK: {r.modelo} — chave {hexa(r.chave)} (setor {r.revisao}, grupo {r.grupo or '?'}). "
                      f"Arquivos em {self.pasta_job}", "ok")
            if self.bib is not None and self.target.img is None:
                try:
                    self._carrega_target_auto()
                except ValueError as e:
                    self._log(str(e), "aviso")
            return {}
        return self._seguro(f)

    def conferir_chave(self) -> dict:
        """Pergunta ao drive conectado se a chave do Source é a dele (só leitura, como o JF)."""
        def f():
            from .ata import detecta
            from .slim import SlimKey
            chave = self.source.chave
            if chave is None:
                raise ValueError("Carregue no Source a chave que quer conferir.")
            with self._operacao() as porta:
                porta.assume_leitor()
                info = detecta(porta)
                d5s = "DG-16D5S" in info.produto
                ok = SlimKey(porta).confere_chave(chave, d5s)
            if ok:
                self._log(f"O drive ({info.produto} {info.revisao}) CONFIRMOU a chave {hexa(chave)}.", "ok")
            else:
                self._log(f"O drive ({info.produto} {info.revisao}) NÃO aceitou a chave {hexa(chave)}.", "erro")
            return {"confere": ok}
        return self._seguro(f)

    # -- MTK Flash 32 -------------------------------------------------------
    def drive_properties(self) -> dict:
        def f():
            from .ata import detecta
            with self._operacao() as porta:
                info = detecta(porta)
            self._log(f"Drive: {info.fabricante} {info.produto} {info.revisao} — {info.familia}", "ok")
            return {"drive": {"vendor": info.fabricante, "modelo": info.produto, "rev": info.revisao,
                              "familia": info.familia, "serial": info.serial}}
        return self._seguro(f)

    def mtk_intro(self) -> dict:
        def f():
            from .mtk import MTK, _entra
            with self._operacao() as porta:
                porta.assume_leitor()
                m = MTK(porta)
                _entra(m, self._ck3i(), lambda t: self._log(t, "aviso"))
                info = m.id_flash()
            self.info_flash = {"status": f"0x{info.status_intro:02X}", "vendor": f"0x{info.fabricante:02X}",
                               "device": f"0x{info.dispositivo:02X}", "nome": info.nome,
                               "spi": f"0x{info.status_spi:02X}" if info.status_spi is not None else "—"}
            self._log("Drive em modo vendor. " + info.resumo().replace("\n", " · "), "ok")
            return {}
        return self._seguro(f)

    def mtk_outro(self) -> dict:
        def f():
            from .mtk import MTK
            with self._operacao() as porta:
                st = MTK(porta).outro()
            self.info_flash = None
            self._log(f"Outro enviado (status 0x{st:02X}).", "ok")
            return {}
        return self._seguro(f)

    def mtk_ler(self) -> dict:
        def f():
            from .mtk import dump_seguro
            with self._operacao() as porta:
                img, info = dump_seguro(porta, lambda a, t: self._js("progresso", a, t),
                                        lambda m: self._log(m, "aviso"), 2, ck3i=self._ck3i())
            fw = analisa(img, self.bib)
            self.pasta_job = self._nova_pasta_job(fw, img)
            (self.pasta_job / "dump_original.bin").write_bytes(img)
            self._log(f"Backup salvo: {self.pasta_job / 'dump_original.bin'}", "ok")
            self.source.carrega("dump_original.bin", img, self.bib)
            self._log(f"Source: {fw.familia} {fw.modelo} — chave {fw.chave_hex} [{fw.chave_situacao}]",
                      "ok" if fw.chave_situacao == "ok" else "aviso")
            if self.bib is not None and self.target.img is None:
                try:
                    self._carrega_target_auto()
                except ValueError as e:
                    self._log(str(e), "aviso")
            return {}
        return self._seguro(f)

    def mtk_gravar(self, liteon_erase: bool = False) -> dict:
        def f():
            from .mtk import grava_seguro
            if self.target.img is None or not self.target.fw.pode_gravar:
                raise ValueError("Não há Target gravável carregado (FirmwareTool 32).")
            if (self.source.chave and self.target.fw.chave != self.source.chave
                    and not self.target.nome.startswith("keycr_")):
                raise ValueError("A chave do Target é diferente da do Source: faça o Spoof antes de gravar.")
            from . import slim
            if slim.revisao_d4s(self.target.img):
                return self._grava_d4s()
            if not liteon_erase and (self.pasta_job is None
                                     or not (self.pasta_job / "dump_original.bin").exists()):
                raise ValueError("Faça o Read (backup) deste drive antes do Write. Assim, se algo der "
                                 "errado, o original está guardado na pasta do serviço.")
            if self.pasta_job is None:
                self.pasta_job = self._nova_pasta_job(self.target.fw, self.target.img)
            (self.pasta_job / "gravado.bin").write_bytes(self.target.img)
            self._log(f"Write iniciado: {self.target.nome} (chave {self.target.fw.chave_hex}).", "info")
            with self._operacao() as porta:
                grava_seguro(porta, self.target.img, lambda a, t: self._js("progresso", a, t),
                             lambda m: self._log(m, "aviso"), liteon_erase=bool(liteon_erase),
                             ck3i=self._ck3i())
            self._log("GRAVADO E CONFERIDO. Pode desligar o leitor e montar no console.", "ok")
            return {}
        return self._seguro(f)

    def _grava_d4s(self) -> dict:
        from .slim_flash import grava_d4s
        if not self.target.spoofado:
            raise ValueError("DG-16D4S: faça o Spoof com o Dummy.bin do SlimKey do drive original antes do Write.")
        if self.pasta_job is None:
            self.pasta_job = self._nova_pasta_job(self.target.fw, self.target.img)
        (self.pasta_job / "gravado.bin").write_bytes(self.target.img)
        self._log(f"Write D4S iniciado: {self.target.nome} (chave {self.target.fw.chave_hex}).", "info")
        with self._operacao() as porta:
            notas = grava_d4s(porta, self.target.img, ck3i=self._ck3i(),
                              aviso=lambda m: self._log(m, "info"),
                              progresso=lambda a, t: self._js("progresso", a, t))
        for n in notas:
            self._log(n, "ok")
        self._log("GRAVADO E CONFERIDO. Pode desligar o leitor e montar no console.", "ok")
        return {}

    def abrir_pasta_job(self) -> dict:
        import os
        p = self.pasta_job or self._pasta_trabalho()
        if hasattr(os, "startfile"):
            os.startfile(p)  # type: ignore[attr-defined]
        return self._seguro(lambda: {})


def main() -> None:
    import webview
    api = Api()
    janela = webview.create_window("RetroFlash 360 — Retrogames Patos de Minas",
                                   str(pasta_recursos() / "index.html"), js_api=api,
                                   width=1120, height=780, min_size=(980, 680),
                                   background_color="#ECE9D8")
    api.janela = janela
    webview.start()


if __name__ == "__main__":
    main()
