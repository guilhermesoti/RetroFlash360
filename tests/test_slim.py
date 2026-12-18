"""SlimKey e Write de Lite-On DG-16D4S (simulados) + conferências com os arquivos reais do JF."""

import os
from pathlib import Path

import pytest

from retroflash360 import aes, slim, slim_flash
from retroflash360.firmware import analisa
from retroflash360.transporte.simulado import CanalSimulado, LeitorSlimSimulado
from retroflash360.transporte.x360usb import X360USBPro

JF = Path(os.environ.get("RETROFLASH_JF", Path(__file__).resolve().parents[2] / "JungleFlasher"))
SLIM = JF / "Stock firmware" / "LiteOn (Slim)"
H = slim.HASHES


def arq(*partes) -> bytes:
    p = JF.joinpath(*partes)
    if not p.exists():
        pytest.skip(f"arquivo de teste não encontrado: {p}")
    return p.read_bytes()


@pytest.fixture(autouse=True)
def sem_espera(monkeypatch):
    monkeypatch.setattr(slim.time, "sleep", lambda s: None)
    monkeypatch.setattr(slim_flash.time, "sleep", lambda s: None)


def _drive_sintetico(rev="0225", d5s=False, hashes=None):
    """Slim inventado: código de barras, chave e setor criptografado coerentes."""
    inq = bytearray(b"\x05\x80\x00\x32\x5b\x00\x00\x00" + b"PLDS    DG-16D4S        0225" + bytes(60))
    if d5s:
        inq[8:36] = b"PLDS    DG-16D5S        1175"
    inq[96:116] = b"D714CG99999999XYZ   "
    idt = bytearray(512)
    idt[54:94] = b"GD-D164S" + b" " * 32          # IDENTIFY com pares trocados
    chave = bytes(0xB0 + 3 * i for i in range(16))   # não pode ser A0 A1 A2... (o bloco ficaria todo igual)
    setor = bytearray(os.urandom(0x1000))
    slim.chave_para_setor(rev, setor, bytes(inq[97:113]), chave)
    serial = bytes(inq[96:116]) + b"\xff" * 4 + b"1A12086116115XXRA0" + b"\xff" * 34
    serial = serial[:80].ljust(0x80, b"\xff") + b"\x01\x04\x01\x00\x02\x01ST\x04\x01\x05\x01"
    lr = LeitorSlimSimulado(bytes(idt), bytes(inq), chave, bytes(setor), serial,
                            hashes=hashes or [H["C0"], H["C1"], H["C2"], H["C3"]])
    return lr, chave


def test_aes_vetor_oficial():
    k = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    p = bytes.fromhex("00112233445566778899aabbccddeeff")
    c = aes.cifra_bloco(k, p)
    assert c.hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"
    assert aes.decifra_bloco(k, c) == p


@pytest.mark.parametrize("rev", ["0225", "0401", "1071", "9504"])
def test_setor_de_chave_ida_e_volta(rev):
    setor = bytearray(os.urandom(0x1000))
    serial, chave = os.urandom(16), os.urandom(16)
    slim.chave_para_setor(rev, setor, serial, chave)
    assert slim.chave_do_setor(rev, bytes(setor), serial) == chave
    assert slim.revisao_que_confere(bytes(setor), serial, chave) in (rev, "9504/0272")


def test_setor_criptografado_do_dummy_real_da_a_chave_do_key_bin():
    dm = arq("drive", "Dummy.bin")
    assert slim.chave_do_setor("0225", dm[0x2A000:0x2B000], dm[0x1FF01:0x1FF11]) == arq("drive", "Key.bin")


def test_marcas_por_hashes():
    assert slim.marcas_por_hashes([H["A0"], H["A1"], H["A2"], H["A3"]]) == (b"\xff" * 6, None, "A")
    assert slim.marcas_por_hashes([H["B0"], H["B1"], H["B2"], H["B3"]])[1] == 0x60
    m, _, g = slim.marcas_por_hashes([H["C0"], H["C1"], H["C2"], H["C4"]])
    assert g == "C" and m[:4] == bytes([0xBB, 0x01, 0xBB, 0x3F])
    m, _, g = slim.marcas_por_hashes([H["E0"], H["E1"], H["E3"], H["E6"]])
    assert g == "E" and m[:4] == bytes([0xBB, 0x01, 0xBB, 0x7F])
    assert "desconhecido" in slim.marcas_por_hashes([bytes(16)])[2]


def test_slimkey_completo_no_drive_simulado():
    lr, chave = _drive_sintetico()
    r = slim.extrai_slimkey(X360USBPro(CanalSimulado(lr)))
    assert r.chave == chave and r.revisao == "0225" and r.grupo == "C"
    assert lr.log[:2] == ["unlock ok", "intro 89 -> 72"]
    fw = analisa(r.dummy)
    assert fw.chave == chave and fw.chave_situacao == "ok" and "DG-16D4S" in fw.modelo
    assert any("SlimKey conferido" in a for a in fw.avisos)
    assert r.serial[0x80:0x86] == b"\x01\x04\x01\x00\x02\x01" and r.serial[20:24] == b"\xff" * 4
    assert r.dummy[0x3F000:0x3F004] == bytes([0xBB, 0x01, 0xBB, 0x7F])
    assert set(r.arquivos()) == {"Key.bin", "Inquiry.bin", "Identify.bin", "Serial.bin", "Dummy.bin"}


def test_slimkey_reproduz_o_dummy_real_do_jungleflasher():
    dm = arq("drive", "Dummy.bin")
    lr = LeitorSlimSimulado(arq("drive", "Identify.bin"), dm[0x2E00:0x2E74], arq("drive", "Key.bin"),
                            dm[0x2A000:0x2B000], arq("drive", "Serial.bin"),
                            hashes=[H["C0"], H["C1"], H["B2"], H["B3"]])
    r = slim.extrai_slimkey(X360USBPro(CanalSimulado(lr)))
    diferencas = [i for i in range(len(dm)) if dm[i] != r.dummy[i]]
    assert diferencas == [0x1F000]          # no JF esse byte é lixo de memória (0xCD)
    for nome in ("Key.bin", "Inquiry.bin", "Identify.bin", "Serial.bin"):
        assert r.arquivos()[nome] == arq("drive", nome), nome


def test_slimkey_d5s_usa_chave_de_sessao():
    lr, chave = _drive_sintetico(d5s=True, hashes=[H["A0"], H["A1"], H["A2"], H["A3"]])
    r = slim.extrai_slimkey(X360USBPro(CanalSimulado(lr)))
    assert r.chave == chave and "DG-16D5S" in r.modelo


def test_drive_nao_confirma_chave_errada():
    lr, chave = _drive_sintetico()
    s = slim.SlimKey(X360USBPro(CanalSimulado(lr)))
    assert s.confere_chave(chave) and not s.confere_chave(bytes(16))


def test_slimkey_recusa_drive_que_nao_e_slim():
    from retroflash360.transporte.simulado import LeitorSimulado
    inq = b"\x05\x80\x00\x32\x5b\x00\x00\x00" + b"HL-DT-STDVD-ROM DL10N   0500" + bytes(60)
    lr = LeitorSimulado(bytes(512), inq)
    with pytest.raises(slim.ErroSlim, match="não é um Lite-On Slim"):
        slim.extrai_slimkey(X360USBPro(CanalSimulado(lr)))


@pytest.mark.parametrize("rev", ["9504", "0225", "0272", "0401", "1071"])
def test_stocks_d4s_reais_sao_reconhecidos_sem_biblioteca(rev):
    nome = "Orig-1071.BIN" if rev == "1071" else f"Orig-{rev}.bin"
    img = arq("Stock firmware", "LiteOn (Slim)", rev, nome)
    assert slim.revisao_d4s(img) == rev
    fw = analisa(img)
    assert fw.modelo == f"DG-16D4S {rev}" and fw.offset_chave == 0x2A000
    slim_flash.setor_online(rev, img[0x3E000:0x3F000])          # setor 0x3E000 conhecido


def test_1071_stock_real_tem_chave_descriptografada():
    fw = analisa(arq("Stock firmware", "LiteOn (Slim)", "1071", "Orig-1071.BIN"))
    assert fw.chave_hex == "516C964027EA0ECA96D1788987382323" and fw.chave_situacao == "ok"


def test_spoof_slim_real_so_muda_setor_serial_e_marcas():
    stock = arq("Stock firmware", "LiteOn (Slim)", "0225", "Orig-0225.bin")
    dm = arq("drive", "Dummy.bin")
    novo, notas = slim.casa_slim(stock, dm)
    assert analisa(novo).chave == arq("drive", "Key.bin")
    fora = [i for i in range(len(stock)) if stock[i] != novo[i]
            and not (0x2A000 <= i < 0x2B000 or 0x1FF00 <= i < 0x1FFE0 or 0x3F000 <= i < 0x3F006)]
    assert fora == []
    with pytest.raises(slim.ErroSlim, match="mesma revisão"):
        slim.casa_slim(arq("Stock firmware", "LiteOn (Slim)", "0401", "Orig-0401.bin"), dm)


def _alvo_0225_sintetico(monkeypatch, dummy):
    alvo = bytearray(os.urandom(0x40000))
    alvo[0x3E000:0x3F000] = b"\xff" * 0x1000
    falso = lambda img: "0225" if len(img) == 0x40000 else None  # noqa: E731
    monkeypatch.setattr(slim, "revisao_d4s", falso)
    monkeypatch.setattr(slim_flash, "revisao_d4s", falso)
    return slim.casa_slim(bytes(alvo), dummy)[0]


def test_write_d4s_desbloqueado_grava_confere_e_devolve_3e000(monkeypatch):
    lr, chave = _drive_sintetico()
    dummy = slim.extrai_slimkey(X360USBPro(CanalSimulado(lr))).dummy
    alvo = _alvo_0225_sintetico(monkeypatch, dummy)
    placa, _ = _drive_sintetico()
    placa.flash = bytearray(os.urandom(0x40000))
    notas = slim_flash.grava_d4s(X360USBPro(CanalSimulado(placa)), alvo)
    assert bytes(placa.flash) == alvo
    assert placa.dumps_online and placa.dumps_online[0][0x800:0x854] == slim_flash.D.BLOCO_3E800_0225
    assert any("confirmou a chave" in n for n in notas)


def test_write_d4s_recusa_placa_travada_sem_tocar_na_flash(monkeypatch):
    lr, _ = _drive_sintetico()
    alvo = _alvo_0225_sintetico(monkeypatch, slim.extrai_slimkey(X360USBPro(CanalSimulado(lr))).dummy)
    placa, _ = _drive_sintetico()
    placa.flash = bytearray(b"\x11" * 0x40000)
    placa.status_spi = 0x8C
    with pytest.raises(slim.ErroSlim, match="NÃO está desbloqueada"):
        slim_flash.grava_d4s(X360USBPro(CanalSimulado(placa)), alvo)
    assert bytes(placa.flash) == b"\x11" * 0x40000


def test_slimkey_spoof_e_write_pela_tela(monkeypatch, tmp_path):
    from retroflash360.app import Api
    lr, chave = _drive_sintetico()
    api = Api()
    api.bib, api.cfg = None, {"pasta_trabalho": str(tmp_path), "usar_ck3i": False}
    api.fabrica_porta = lambda: X360USBPro(CanalSimulado(lr))
    r = api.slimkey()
    assert r["ok"], r.get("erro")
    pasta = Path(r["estado"]["job"])
    assert (pasta / "Key.bin").read_bytes() == chave and (pasta / "Dummy.bin").exists()
    assert r["estado"]["source"]["chave"] == chave.hex().upper()
    assert "SlimKey pronto" in r["estado"]["proximo"]

    alvo = bytearray(os.urandom(0x40000))
    alvo[0x3E000:0x3F000] = b"\xff" * 0x1000
    falso = lambda img: "0225" if len(img) == 0x40000 else None  # noqa: E731
    monkeypatch.setattr(slim, "revisao_d4s", falso)
    monkeypatch.setattr(slim_flash, "revisao_d4s", falso)
    api.target.carrega("stock_0225.bin", bytes(alvo), None)
    r = api.mtk_gravar(False)
    assert not r["ok"] and "Spoof" in r["erro"]
    assert api.spoof()["ok"]
    placa, _ = _drive_sintetico()
    placa.flash = bytearray(os.urandom(0x40000))
    api.fabrica_porta = lambda: X360USBPro(CanalSimulado(placa))
    r = api.mtk_gravar(False)
    assert r["ok"], r.get("erro")
    assert bytes(placa.flash) == api.target.img


def test_conferir_chave_pela_tela(tmp_path):
    from retroflash360.app import Api
    lr, chave = _drive_sintetico()
    api = Api()
    api.bib, api.cfg = None, {"pasta_trabalho": str(tmp_path), "usar_ck3i": False}
    api.fabrica_porta = lambda: X360USBPro(CanalSimulado(lr))
    api.chave_manual(chave.hex())
    assert api.conferir_chave()["confere"] is True
    api.chave_manual("00" * 16)
    assert api.conferir_chave()["confere"] is False


def test_lite_on_reconhecido_sem_biblioteca_mostra_a_chave():
    from retroflash360.casar import casa_ltu2
    base = arq("firmware", "LTU2-1532-v1.0.bin")
    fw = analisa(base)
    assert (fw.familia, fw.modelo) == ("Lite-On LTU2", "LTU2 1532")
    assert analisa(arq("firmware", "LTU2-0502-v1.0.bin")).modelo == "LTU2 0502"
    chave = bytes(0x30 + 7 * i for i in range(16))
    r = casa_ltu2(base, chave, os.urandom(9538), None)
    img = r[0] if isinstance(r, tuple) else r
    fw = analisa(img)                      # sem biblioteca, como no .exe recém-aberto
    assert fw.chave == chave and fw.chave_situacao == "ok"
