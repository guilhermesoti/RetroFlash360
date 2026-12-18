# RetroFlash 360 — Arquitetura e roteiro

## 1. Por que o JungleFlasher/Lizard só funcionam no XP

O JungleFlasher fala com o leitor **direto nos registradores ATA** da controladora IDE/SATA
(portas 0x1F0–0x1F7), com o driver `portio32/64.sys`. Ele coloca o leitor em "modo vendor"
e, nesse modo, o leitor deixa de responder como um drive normal. No Windows 10/11:

- a controladora fica em **AHCI**, que não tem essas portas legadas;
- o `portio64.sys` não tem assinatura válida e o Windows não carrega;
- o driver de armazenamento do Windows vê o drive "sumir" e reseta o barramento no meio da gravação.

Por isso não adianta só refazer a interface: o que precisa mudar é o **meio de comunicação**.
O próprio JungleFlasher já tinha a resposta: com o **X360USB PRO** ele fala com o leitor por
USB, e o adaptador é quem mexe nos registradores. O Windows nunca vê o leitor.

## 2. Camadas do RetroFlash 360

```
┌──────────────────────────────────────────────────────────────┐
│ Interface: janela Tkinter (hoje) → app WPF/Qt (etapa 4)      │
├──────────────────────────────────────────────────────────────┤
│ Fluxos de bancada: analisar · chave do console · casar ·     │
│ backup · gravar · verificar · banco de chaves por cliente    │
├───────────────────────┬──────────────────────────────────────┤
│ firmware.py           │ procedimentos por leitor (etapa 2):  │
│ biblioteca.py         │  MTK (Lite-On Phat, BenQ), Samsung,  │
│ keyvault.py casar.py  │  Hitachi (Mode B), Lite-On Slim      │
├───────────────────────┴──────────────────────────────────────┤
│ ata.py: ATA/ATAPI em PIO (task file, PACKET, DRQ)            │
├──────────────────────────────────────────────────────────────┤
│ PortaATA (transporte/base.py): ler/escrever registrador,     │
│ ler/escrever bloco de dados                                  │
├───────────────┬────────────────────┬─────────────────────────┤
│ X360USB PRO   │ RetroFlash RP2040  │ Simulador (testes)      │
│ (WinUSB)      │ (mesmo protocolo)  │                         │
└───────────────┴────────────────────┴─────────────────────────┘
```

Tudo acima de `PortaATA` não sabe qual adaptador está ligado. Trocar o X360USB PRO pelo
adaptador próprio não muda uma linha dos procedimentos.

### Protocolo do adaptador (o mesmo do X360USB PRO)

Pacotes bulk de até 64 bytes (OUT 0x01, IN 0x81); a resposta repete o comando.

| Envio | Resposta | Função |
|---|---|---|
| `20+r` | `eco, lo, hi` | ler registrador r (0 = dados, 16 bits) |
| `10+r, lo, hi` | `eco` | escrever registrador |
| `40, n` | n bytes | ler n bytes (≤ 64) do registrador de dados |
| `41, n, dados` | 2 bytes | escrever n bytes (≤ 62) |
| `01` / `02` | eco | devolver o leitor ao PC / assumir o leitor |

## 3. O que cada leitor exige (realidade de bancada)

| Leitor | Ler chave | Regravar | Observação |
|---|---|---|---|
| Samsung TS-H943 | dump em modo vendor | sim | chave em texto puro no setor 0x4000 |
| BenQ VAD6038 | dump após "unlock" | sim | chave em 0xA000–0xEFFF |
| Hitachi GDR-3120L | Mode B (ATAPI) | sim | 78/79 precisam do CD de unlock; corrigir checksum |
| Lite-On DG-16D2S (Phat) | DVDKey (comandos A8/FD) | sim, após "Lite-On Erase" | imagem embaralhada, chave espalhada |
| Lite-On DG-16D4S 9504/0272 | SlimKey | sim | setor de chave em 0x2A000 |
| Lite-On DG-16D4S 0225 | SlimKey | **não por software** | flash W25X20 travada por hardware (/WP). Caminho físico: probe/"Kamikaze" ou trocar a placa |
| Lite-On DG-16D5S 1175/1532 | pela RAM do leitor | depende da placa | LTU2 com a chave do console (Key.bin + C-R.bin) |

**Chave quando a placa morreu:** a mesma chave está no KeyVault do console. Com a NAND e
a CPU key (fluxo que você já usa com J-Runner), o RetroFlash tira a chave (`chave-kv`) e casa
num leitor de troca (`casar`).

## 4. Adaptador próprio "RetroFlash" (etapa 3)

Objetivo: substituir o X360USB PRO (fora de linha e caro) por uma placa barata de bancada.

**Por que não dá para ligar o RP2040 direto no SATA:** SATA é serial de 1,5 Gbit/s. Nenhum
microcontrolador comum fala isso. O X360USB PRO e o Lizard usam um **chip ponte PATA→SATA**
(o Lizard usa um Marvell 88SA8030). O microcontrolador fala IDE paralelo com a ponte, e a
ponte fala SATA com o leitor.

**Montagem proposta:**

- **Raspberry Pi Pico (RP2040)** ou Pico 2 (RP2350, mais pinos);
- **conversor IDE→SATA** comum (placa com Marvell 88SA8052 ou JMicron JM20330, do tipo que
  encaixa no IDE da placa-mãe e recebe um drive SATA). É exatamente a ponte que falta;
- MOSFET para **ligar/desligar a alimentação do leitor** (substitui o CK3i) e botão de bandeja;
- conector SPI de 8 pinos para **gravação direta no chip de flash** do leitor (modo "probe":
  recupera placa Lite-On apagada ou travada, sem depender do firmware do leitor).

**Pinos do Pico (proposta, 26 GPIO):**

| Sinal IDE | GPIO |
|---|---|
| DD0–DD15 (dados) | GP0–GP15 |
| DA0–DA2 (endereço) | GP16–GP18 |
| CS0 / CS1 | GP19 / GP20 |
| DIOR / DIOW | GP21 / GP22 |
| RESET | GP26 |
| Alimentação do leitor (MOSFET) | GP27 |
| INTRQ (opcional) | GP28 |

As pontes 88SA8052/JM20330 trabalham com I/O de 3,3 V. Mesmo assim, meça o lado IDE da sua
placa antes de ligar. Se for 5 V, coloque 74LVC245 no meio.

**Firmware:** TinyUSB, classe vendor, com o **mesmo protocolo de pacotes do X360USB PRO**. As
leituras e escritas de registrador ficam num programa PIO do RP2040, no tempo do PIO modo 0.
O RetroFlash 360 usa a mesma classe `X360USBPro` (muda só o VID/PID). O adaptador também
funcionaria no JungleFlasherWeb (veja a seção 6).

## 5. Roteiro

| Etapa | Entrega | Situação |
|---|---|---|
| 1 | Núcleo: análise de firmware, biblioteca de stocks, chave do KV/NAND, casar (Samsung/BenQ/Hitachi/Lite-On Phat), protocolo X360USB PRO, ATA/ATAPI, simulador, janela simples, testes com arquivos reais | **pronta** |
| 2 | Procedimentos no leitor: unlock/modo vendor de cada marca, **dump**, apagar, **gravar**, verificar; Lite-On Slim (SlimKey, setor de chave criptografado); Hitachi Mode B; imagens Hitachi criptografadas | próxima |
| 3 | Adaptador RetroFlash RP2040: placa, firmware TinyUSB+PIO, modo SPI direto, controle de energia | depois da 2 |
| 4 | Programa final: interface nova, histórico/banco de chaves por cliente e OS (integração com o ERP da loja), instalador `.exe` | final |

Cada procedimento da etapa 2 é testado primeiro no **simulador** e só depois num leitor de
sucata, nunca direto num leitor de cliente.

## 6. Referências usadas

- **JungleFlasherWeb** (github.com/mitchellwaite/JungleFlasherWeb): o JungleFlasher reconstruído
  como página web. Funciona no Chrome/Edge do Windows 11 com o X360USB PRO no driver WinUSB.
  Serve de solução para usar já e foi a fonte das regras de cada família. Não tem licença
  publicada, então o RetroFlash foi escrito do zero (as regras de formato são fatos técnicos,
  mas o código não foi copiado).
- **360-Lizard-RE** (github.com/Pheeeeenom/360-Lizard-RE, GPL-3.0): clone de hardware do 360
  Lizard (PIC18F87J11 + FT232RL + ponte Marvell). Confirma a arquitetura microcontrolador + ponte.
- Documentação do pacote do JungleFlasher (`jftut1.4.5.pdf`, `The_Firmware_Mod.pdf`).
