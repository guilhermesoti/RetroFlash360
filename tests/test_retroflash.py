"""Testes com os arquivos reais da pasta do JungleFlasher.

Aponte a pasta com a variável RETROFLASH_JF (padrão: ../JungleFlasher ao lado do projeto).
Testes que precisam de um arquivo que não existe são pulados.
"""

import os
from pathlib import Path

import pytest

from retroflash360.ata import ErroATA, detecta
from retroflash360.biblioteca import Biblioteca
from retroflash360.casar import ErroCasar, casa_chave
from retroflash360.firmware import analisa
from retroflash360.keyvault import ErroKV, criptografa_kv, extrai_dvd_key, kv_da_nand
from retroflash360.transporte.simulado import CanalSimulado, LeitorSimulado
from retroflash360.transporte.x360usb import X360USBPro

JF = Path(os.environ.get("RETROFLASH_JF", Path(__file__).resolve().parents[2] / "JungleFlasher"))
STOCK = JF / "Stock firmware"
EXTRATO = next(JF.glob("Extracts-*"), JF / "Extracts")
CHAVE_TESTE = bytes.fromhex("0123456789ABCDEFFEDCBA9876543210")


def arq(*partes) -> bytes:
    p = JF.joinpath(*partes)
    if not p.exists():
        pytest.skip(f"arquivo de teste não encontrado: {p}")
    return p.read_bytes()


@pytest.fixture(scope="module")
def bib():
    if not STOCK.exists():
        pytest.skip("pasta Stock firmware não encontrada")
    return Biblioteca.da_pasta(STOCK)


# --- KeyVault -----------------------------------------------------------------

def test_kv_dec_da_a_mesma_chave_do_key_bin():
    kv = arq(EXTRATO.name, "KV_dec.bin")
    res = extrai_dvd_key(kv)
    assert res.dvd_key == arq(EXTRATO.name, "key.bin")
    assert res.serial_console == EXTRATO.name.split("-")[1]
    assert res.confiavel


def test_kv_criptografado_ida_e_volta_e_cpu_key_errada():
    kv_dec = arq(EXTRATO.name, "KV_dec.bin")
    cpu = bytes(range(16))
    kv_en = criptografa_kv(kv_dec, cpu)
    assert kv_en[:16] == kv_dec[:16] and kv_en != kv_dec
    assert extrai_dvd_key(kv_en, cpu).dvd_key == kv_dec[0x100:0x110]
    with pytest.raises(ErroKV):
        extrai_dvd_key(kv_en, bytes(16))
    with pytest.raises(ErroKV):
        extrai_dvd_key(kv_en)          # sem CPU key


def test_kv_dentro_de_uma_nand_com_ecc():
    kv_dec = arq(EXTRATO.name, "KV_dec.bin")
    cpu = bytes(range(16, 32))
    limpo = bytearray(b"\xff" * 0x20000)
    limpo[0x4000:0x8000] = criptografa_kv(kv_dec, cpu)
    nand = b"".join(bytes(limpo[i:i + 0x200]) + b"\xee" * 0x10 for i in range(0, len(limpo), 0x200))
    assert len(nand) % 0x4200 == 0
    assert kv_da_nand(nand) == bytes(limpo[0x4000:0x8000])
    assert extrai_dvd_key(nand, cpu).dvd_key == kv_dec[0x100:0x110]


# --- Análise de firmware ---------------------------------------------------------

def test_dummy_do_slimkey_bate_com_key_bin():
    fw = analisa(arq("drive", "Dummy.bin"))
    assert fw.chave == arq("drive", "Key.bin")
    assert fw.chave_situacao == "ok" and not fw.pode_gravar
    assert "DG-16D4S" in fw.modelo


@pytest.mark.parametrize("caminho, familia, modelo", [
    (("Samsung", "Samsung_Post_13141", "SAM_OFW.bin"), "Samsung", "MS28"),
    (("BenQ", "BenQ_Pre_13141", "orig-64930C-A030.bin"), "BenQ", "64930C"),
    (("BenQ", "BenQ_Post_13141", "orig-04421C-A020.bin"), "BenQ", "0442"),
    (("Hitachi (Phat)", "orig47.bin"), "Hitachi", "0047"),
    (("Hitachi (Phat)", "orig79-4e10.bin"), "Hitachi", "0079 (4E10)"),
    (("LiteOn (Phat)", "LiteOn_Pre_13141", "orig-83850C.bin"), "DG-16D2S", "83850C"),
    (("LiteOn (Slim)", "0225", "Orig-0225.bin"), "DG-16D4S", "0225"),
    (("LiteOn (Slim)", "9504", "Orig-9504.bin"), "DG-16D4S", "9504"),
])
def test_identifica_cada_familia(bib, caminho, familia, modelo):
    fw = analisa(arq("Stock firmware", *caminho), bib)
    assert familia in fw.familia and modelo in fw.modelo, fw.resumo()
    assert fw.offset_chave is not None


def test_hitachi_tabela_de_revisao_bate_com_o_nome_do_arquivo(bib):
    for p in sorted((STOCK / "Hitachi (Phat)").glob("orig*.bin")):
        fw = analisa(p.read_bytes(), bib)
        numero = p.stem[4:6]
        assert f"00{numero}" in fw.modelo, (p.name, fw.modelo)
        if "-" in p.stem:
            assert fw.offset_chave == int(p.stem.split("-")[1], 16)


def test_liteon_cfw_da_pasta_e_um_0272_stock_com_chave(bib):
    fw = analisa(arq("LITEON_CFW.bin"), bib)
    assert "0272" in fw.modelo and fw.versao.startswith("Stock")
    assert fw.chave_situacao == "ok"


# --- Casar chave ---------------------------------------------------------------------

@pytest.mark.parametrize("caminho", [
    ("Samsung", "Samsung_Post_13141", "SAM_OFW.bin"),
    ("BenQ", "BenQ_Pre_13141", "orig-64930C-A030.bin"),
    ("Hitachi (Phat)", "orig47.bin"),
    ("Hitachi (Phat)", "orig79-4d20.bin"),
    ("LiteOn (Phat)", "LiteOn_Pre_13141", "orig-83850C.bin"),
])
def test_casar_grava_e_confere_a_chave(bib, caminho):
    stock = arq("Stock firmware", *caminho)
    nova, fw = casa_chave(stock, CHAVE_TESTE, bib)
    assert fw.chave == CHAVE_TESTE and len(nova) == len(stock)
    mudou = sum(a != b for a, b in zip(stock, nova))
    assert mudou <= 20, f"mexeu em {mudou} bytes"   # chave + checksum do Hitachi
    if fw.familia.startswith("Hitachi"):
        assert fw.checksum_ok is True
    if "Lite-On" in fw.familia:
        assert fw.versao.startswith("Stock")


def test_casar_com_chave_do_kv_num_hitachi(bib):
    chave = extrai_dvd_key(arq(EXTRATO.name, "KV_dec.bin")).dvd_key
    _, fw = casa_chave(arq("Stock firmware", "Hitachi (Phat)", "orig59.bin"), chave, bib)
    assert fw.chave == arq(EXTRATO.name, "key.bin")


def test_casar_recusa_slim_dummy_e_chave_zerada(bib):
    with pytest.raises(ErroCasar):
        casa_chave(arq("Stock firmware", "LiteOn (Slim)", "0272", "Orig-0272.bin"), CHAVE_TESTE, bib)
    with pytest.raises(ErroCasar):
        casa_chave(arq("drive", "Dummy.bin"), CHAVE_TESTE, bib)
    with pytest.raises(ErroCasar):
        casa_chave(arq("Stock firmware", "Samsung", "Samsung_Pre_13141", "orig-ms28.bin"), bytes(16), bib)


# --- Leitor pelo protocolo do X360USB PRO (simulado) ------------------------------------

def test_detecta_leitor_simulado_com_os_dados_reais():
    leitor = LeitorSimulado(arq("drive", "Identify.bin"), arq("drive", "Inquiry.bin"))
    canal = CanalSimulado(leitor)
    info = detecta(X360USBPro(canal))
    assert info.modelo.startswith("PLDS") and "DG-16D4S" in info.modelo
    assert info.serial == "D714CG10380300BBH"
    assert info.revisao == "0225" and "Slim" in info.familia
    assert info.inquiry == arq("drive", "Inquiry.bin")
    assert canal.pacotes > 20


def test_detecta_sem_leitor_da_erro_claro():
    with pytest.raises(ErroATA, match="Nenhum leitor"):
        detecta(X360USBPro(CanalSimulado(None)))


# --- Modo vendor MTK (Lite-On Phat), só leitura -------------------------------------------

def _porta_mtk(flash, **kw):
    from retroflash360.transporte.simulado import LeitorMTKSimulado
    leitor = LeitorMTKSimulado(flash, **kw)
    return X360USBPro(CanalSimulado(leitor)), leitor


def test_dump_lite_on_phat_simulado_devolve_a_flash_inteira(bib):
    from retroflash360.mtk import dump_seguro
    flash = arq("Stock firmware", "LiteOn (Phat)", "LiteOn_Pre_13141", "orig-83850C.bin")
    porta, leitor = _porta_mtk(flash, intro_ok_depois=3)
    avisos, passos = [], []
    img, info = dump_seguro(porta, lambda a, t: passos.append(a), avisos.append)
    assert img == flash
    assert info.nome.startswith("Winbond") and info.status_spi == 0
    assert passos[-1] == 1024 and any("Desligue e ligue" in a for a in avisos)
    assert not leitor.vendor                       # saiu do modo vendor (outro)
    assert "83850C" in analisa(img, bib).modelo     # o dump é reconhecido


def test_dump_repete_pagina_com_erro_e_cancela_chip_desconhecido():
    from retroflash360.mtk import ErroVendor, dump_seguro
    flash = bytes(range(256)) * 1024
    porta, leitor = _porta_mtk(flash)
    leitor.erros_pagina = 5
    img, _ = dump_seguro(porta, leituras=1)
    assert img == flash
    porta, leitor = _porta_mtk(flash, id_flash=(0x12, 0x34))
    with pytest.raises(ErroVendor, match="desconhecido"):
        dump_seguro(porta)
    assert not leitor.vendor


def test_status_spi_travado():
    from retroflash360.mtk import MTK
    porta, _ = _porta_mtk(bytes(0x40000), status_spi=0x8C)
    m = MTK(porta)
    assert m.intro() == 0x72
    info = m.id_flash()
    assert info.status_spi == 0x8C and "TRAVADA" in info.resumo()


# --- Gravação MTK (Lite-On Phat) no simulador ----------------------------------------------

def test_grava_lite_on_phat_destrava_apaga_grava_confere_e_trava(bib):
    from retroflash360.mtk import grava_seguro
    original = arq("Stock firmware", "LiteOn (Phat)", "LiteOn_Pre_13141", "orig-83850C.bin")
    nova, _ = casa_chave(original, CHAVE_TESTE, bib)
    porta, leitor = _porta_mtk(original, status_spi=0x8C)
    avisos = []
    info = grava_seguro(porta, nova, aviso=avisos.append)
    assert bytes(leitor.flash) == nova
    assert leitor.apagou and leitor.status_spi == 0x8C and not leitor.vendor
    assert any("destravando" in a for a in avisos)
    assert analisa(bytes(leitor.flash), bib).chave == CHAVE_TESTE
    assert info.nome.startswith("Winbond")


def test_grava_com_liteon_erase(bib):
    from retroflash360.mtk import grava_seguro
    original = arq("Stock firmware", "LiteOn (Phat)", "LiteOn_Pre_13141", "orig-83850C.bin")
    nova, _ = casa_chave(original, CHAVE_TESTE, bib)
    porta, leitor = _porta_mtk(original, status_spi=0x8C)
    grava_seguro(porta, nova, liteon_erase=True)
    assert leitor.liteon_erase_pedido and bytes(leitor.flash) == nova


def test_grava_falha_na_conferencia_avisa():
    from retroflash360.mtk import ErroVendor, MTK, grava_seguro
    porta, leitor = _porta_mtk(bytes(0x40000))
    original = MTK.grava_flash
    def grava_com_defeito(self, img, progresso=None):
        original(self, img[:-1] + b"\x00", progresso)   # último byte sai errado
    MTK.grava_flash = grava_com_defeito
    try:
        with pytest.raises(ErroVendor, match="CONFERÊNCIA FALHOU"):
            grava_seguro(porta, b"\x5a" * 0x40000)
    finally:
        MTK.grava_flash = original


# --- Botões da interface (Api) contra o adaptador simulado: nada pode travar -----------------

def _chama(funcao, *args, segundos=60):
    import threading
    res = {}
    t = threading.Thread(target=lambda: res.update(r=funcao(*args)), daemon=True)
    t.start()
    t.join(segundos)
    assert not t.is_alive(), f"{funcao.__name__} TRAVOU"
    return res["r"]


def test_botoes_da_tela_nao_travam_e_fazem_o_servico(bib, tmp_path):
    from retroflash360.app import Api
    from retroflash360.transporte.simulado import LeitorMTKSimulado
    api = Api()
    api.bib, api.cfg = bib, {"pasta_trabalho": str(tmp_path)}

    leitor_atapi = LeitorSimulado(arq("drive", "Identify.bin"), arq("drive", "Inquiry.bin"))
    api.fabrica_porta = lambda: X360USBPro(CanalSimulado(leitor_atapi))
    r = _chama(api.drive_properties)
    assert r["ok"] and r["drive"]["modelo"] == "DG-16D4S"
    r = _chama(api.drive_properties)            # segunda vez: a trava foi solta
    assert r["ok"]

    stock = arq("Stock firmware", "LiteOn (Phat)", "LiteOn_Pre_13141", "orig-83850C.bin")
    original, _ = casa_chave(stock, CHAVE_TESTE, bib)    # leitor "do cliente" com chave real
    leitor = LeitorMTKSimulado(original, status_spi=0x8C)
    api.fabrica_porta = lambda: X360USBPro(CanalSimulado(leitor))

    assert _chama(api.mtk_intro)["ok"]
    r = _chama(api.mtk_ler)
    assert r["ok"], r.get("erro")
    e = r["estado"]
    assert e["source"]["chave"] == "0123456789ABCDEFFEDCBA9876543210"
    assert not e["target"]["vazio"] and "83850C" in e["target"]["modelo"]
    assert (Path(e["job"]) / "dump_original.bin").read_bytes() == original

    r = _chama(api.mtk_gravar, False)            # sem spoof: tem que recusar
    assert not r["ok"] and "Spoof" in r["erro"]
    assert _chama(api.spoof)["ok"]
    r = _chama(api.mtk_gravar, False)
    assert r["ok"], r.get("erro")
    assert bytes(leitor.flash) == api.target.img
    assert _chama(api.mtk_outro)["ok"]


# --- LTU2 azul: Intro só na partida, pelo CK3i (como no X360USB PRO2 real) --------------------

def _ltu2_simulado():
    from retroflash360.transporte.ck3i import CK3i, CK3iSimulado
    from retroflash360.transporte.simulado import LeitorMTKSimulado
    flash = arq("firmware", "LTU2-0500-v1.0.bin")
    leitor = LeitorMTKSimulado(flash)
    leitor.so_na_partida = True
    leitor.regs[7] = 0x51                    # drive ligado e já recusando intro, como no teste real
    ck = CK3iSimulado(leitor)
    return flash, leitor, (lambda: X360USBPro(CanalSimulado(leitor))), (lambda: CK3i(ck)), ck


def test_ltu2_intro_normal_e_recusada_mas_com_ck3i_entra():
    from retroflash360.mtk import MTK
    _, leitor, porta, ck3i, ck = _ltu2_simulado()
    m = MTK(porta())
    assert m.intro() == 0x51                 # sem religar: recusada (igual ao hardware)
    assert m.intro_com_ck3i(ck3i()) == 0x72
    assert ck.eventos[-2:] == ["desliga", "liga"]


def test_ltu2_reconhecida_e_restaurar_backup_pela_tela(tmp_path):
    from retroflash360.app import Api
    flash, leitor, porta, ck3i, _ = _ltu2_simulado()
    bib = Biblioteca.da_pasta(JF / "firmware")
    api = Api()
    api.bib, api.cfg = bib, {"pasta_trabalho": str(tmp_path), "usar_ck3i": True}
    api.fabrica_porta, api.fabrica_ck3i = porta, ck3i
    r = _chama(api.mtk_ler)
    assert r["ok"], r.get("erro")
    assert r["estado"]["source"]["familia"] == "Lite-On LTU2"
    assert "LTU2 0500" in r["estado"]["source"]["modelo"]
    assert _chama(api.restaurar_backup)["ok"]
    leitor.flash[:] = b"\xff" * len(leitor.flash)   # "estragou": vamos regravar o backup
    r = _chama(api.mtk_gravar, False)
    assert r["ok"], r.get("erro")
    assert bytes(leitor.flash) == flash


def test_casar_recusa_ltu2():
    bib = Biblioteca.da_pasta(JF / "firmware")
    with pytest.raises(ErroCasar, match="Key C/R"):
        casa_chave(arq("firmware", "LTU2-0500-v1.0.bin"), CHAVE_TESTE, bib)


def test_erase_que_nao_apaga_e_pego_antes_de_gravar():
    from retroflash360.mtk import ErroVendor, grava_seguro
    original = bytes(range(256)) * 1024
    porta, leitor = _porta_mtk(original)
    leitor.erase_quebrado = True
    with pytest.raises(ErroVendor, match="apagar não funcionou"):
        grava_seguro(porta, b"\x00" * 0x40000)
    assert bytes(leitor.flash) == original           # nada foi gravado


def test_write_exige_backup_e_registro_do_servico(bib, tmp_path):
    from retroflash360.app import Api
    flash, leitor, porta, ck3i, _ = _ltu2_simulado()
    api = Api()
    api.bib, api.cfg = Biblioteca.da_pasta(JF / "firmware"), {"pasta_trabalho": str(tmp_path)}
    api.fabrica_porta, api.fabrica_ck3i = porta, ck3i      # CK3i automático (opção não marcada)
    api.target.carrega("x.bin", flash, api.bib)
    api.target.spoofado = True
    r = _chama(api.mtk_gravar, False)
    assert not r["ok"] and "backup" in r["erro"]
    assert _chama(api.mtk_ler)["ok"]
    assert _chama(api.restaurar_backup)["ok"]
    assert _chama(api.mtk_gravar, False)["ok"]
    reg = (api.pasta_job / "registro.txt").read_text(encoding="utf-8")
    assert "GRAVADO E CONFERIDO" in reg and "apagada e conferida" in reg


# --- Key C/R (LTU2) ---------------------------------------------------------------------------

def test_key_cr_ltu2_so_muda_cr_e_chave():
    from retroflash360.casar import CR_OFFSET, casa_ltu2
    bib = Biblioteca.da_pasta(JF / "firmware")
    base = arq("firmware", "LTU2-0500-v1.0.bin")
    cr = bytes((i * 7) & 0xFF for i in range(9538))
    nova, fw = casa_ltu2(base, CHAVE_TESTE, cr, bib)
    assert fw.chave == CHAVE_TESTE and nova[CR_OFFSET:CR_OFFSET + 9538] == cr
    fora = [i for i, (a, b) in enumerate(zip(base, nova)) if a != b and not CR_OFFSET <= i < CR_OFFSET + 9538]
    assert len(fora) <= 16
    with pytest.raises(ErroCasar, match="9538"):
        casa_ltu2(base, CHAVE_TESTE, cr[:100], bib)
    with pytest.raises(ErroCasar, match="LTU2"):
        casa_ltu2(arq("Stock firmware", "Hitachi (Phat)", "orig47.bin"), CHAVE_TESTE, cr, bib)


def test_key_cr_pela_tela_grava_e_confere_kv(tmp_path):
    from retroflash360.app import Api
    flash, leitor, porta, ck3i, _ = _ltu2_simulado()
    extr = tmp_path / "Extracts-123"
    extr.mkdir()
    kv = bytearray(arq(EXTRATO.name, "KV_dec.bin"))
    chave = bytes(kv[0x100:0x110])
    (extr / "key.bin").write_bytes(chave)
    (extr / "C-R.bin").write_bytes(b"\x42" * 9538)
    (extr / "KV_dec.bin").write_bytes(bytes(kv))
    api = Api()
    api.bib, api.cfg = Biblioteca.da_pasta(JF / "firmware"), {"pasta_trabalho": str(tmp_path / "s")}
    api.fabrica_porta, api.fabrica_ck3i = porta, ck3i
    assert _chama(api.mtk_ler)["ok"]
    r = _chama(api.key_cr, str(extr))
    assert r["ok"], r.get("erro")
    assert r["estado"]["target"]["chave"] == chave.hex().upper()
    r = _chama(api.mtk_gravar, False)
    assert r["ok"], r.get("erro")
    assert analisa(bytes(leitor.flash), api.bib).chave == chave
    (extr / "key.bin").write_bytes(CHAVE_TESTE)                 # key.bin trocado: tem de recusar
    assert not _chama(api.key_cr, str(extr))["ok"]


def test_osig_do_kv_e_key_cr_escolhe_base_do_modelo_original(tmp_path):
    from retroflash360.app import Api
    from retroflash360.keyvault import osig_do_kv
    kv = bytearray(arq(EXTRATO.name, "KV_dec.bin"))
    assert osig_do_kv(bytes(kv)) == "PLDS    DG-16D5S        1175"
    flash, leitor, porta, ck3i, _ = _ltu2_simulado()          # placa LTU2 0500
    extr = tmp_path / "Extracts-x"
    extr.mkdir()
    (extr / "key.bin").write_bytes(bytes(kv[0x100:0x110]))
    (extr / "C-R.bin").write_bytes(b"\x33" * 9538)
    (extr / "KV_dec.bin").write_bytes(bytes(kv))
    api = Api()
    api.bib, api.cfg = Biblioteca.da_pasta(JF / "firmware"), {"pasta_trabalho": str(tmp_path / "s")}
    api.fabrica_porta, api.fabrica_ck3i = porta, ck3i
    assert _chama(api.mtk_ler)["ok"]
    r = _chama(api.key_cr, str(extr))
    assert r["ok"], r.get("erro")
    assert r["estado"]["target"]["modelo"] == "LTU2 1175"     # mesmo modelo do leitor original
