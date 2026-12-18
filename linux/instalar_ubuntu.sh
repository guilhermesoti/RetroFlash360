#!/bin/sh
# RetroFlash 360 no Ubuntu (uma vez só)
set -e
cd "$(dirname "$0")/.."
sudo apt-get install -y python3-venv python3-gi gir1.2-webkit2-4.1 libusb-1.0-0
sudo install -m 644 linux/99-x360usb.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules && sudo udevadm trigger
python3 -m venv --system-site-packages .venv
.venv/bin/pip install -q pyusb pywebview
echo "Pronto. Desligue e ligue o X360USB PRO na USB e rode: linux/iniciar_ubuntu.sh"
