# PyInstaller: gera dist\RetroFlash360.exe (um arquivo só, sem console)
import libusb_package, os
dll = os.path.join(os.path.dirname(libusb_package.__file__), "libusb-1.0.dll")
a = Analysis(
    ["iniciar_app.py"],
    datas=[("retroflash360/ui", "ui")],
    binaries=[(dll, ".")] if os.path.exists(dll) else [],
    hiddenimports=["libusb_package", "usb.backend.libusb1", "webview.platforms.edgechromium",
                   "clr_loader", "pythonnet"],
)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, a.binaries, a.datas, name="RetroFlash360", console=False,
          icon=None, upx=False)
