## RetroFlash 360 — Retrogames Patos de Minas

Baixe o **RetroFlash360.exe** abaixo e rode. Não precisa instalar nada (Windows 10/11).
Na primeira vez, se aparecer "O Windows protegeu o computador": *Mais informações → Executar assim mesmo*.

### Antes de ligar o X360USB PRO (uma vez só)
Zadig (portátil) → *Options → List All Devices* → **X360USB PRO 64** (`11D4 8333`) → **WinUSB** → *Replace Driver*.

### O que tem nesta versão (0.2.0)
- Analisar firmware/dump: Samsung, BenQ, Hitachi, Lite-On Phat e Slim, Dummy do JungleFlasher
- Chave do console pelo KV ou pela NAND (com CPU key)
- Casar leitor de troca: Samsung, BenQ, Hitachi (corrige checksum) e Lite-On Phat
- Detectar o leitor no X360USB PRO (WinUSB)
- Ler a flash do Lite-On Phat (2 leituras comparadas; não apaga nem grava nada)

### Ainda não
- Gravar/apagar a flash pelo adaptador (depois da leitura confirmada no hardware)
- Unlock/leitura de BenQ, Samsung e Hitachi; Lite-On Slim 0225/0401/1071
