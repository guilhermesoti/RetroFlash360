# RetroFlash 360

Ferramenta moderna da **Retrogames Patos de Minas** para recuperar leitores de Xbox 360,
feita para **Windows 11** (roda também no Ubuntu). Substitui o fluxo do JungleFlasher e do
Lizard Toolbox **sem PortIO, sem Windows XP e sem driver antigo**.

> Versão 0.2. Etapa 1 completa e etapa 2 começando pela leitura. O que já funciona está na tabela abaixo. O plano completo está em
> [`docs/ARQUITETURA.md`](docs/ARQUITETURA.md).

## O que já faz

| Função | Leitores | Situação |
|---|---|---|
| Identificar firmware/dump (modelo, versão, onde está a chave) | Samsung, BenQ, Hitachi, Lite-On Phat e Slim, Dummy do JungleFlasher | ✅ testado com os seus arquivos |
| Ler a chave (DVD key) do firmware | Samsung, BenQ, Hitachi, Lite-On Phat, Lite-On 9504/0272, Dummy | ✅ |
| Ler a chave do **console** (KV_dec, KV_en + CPU key, ou NAND inteira) | qualquer console | ✅ confere pelo número de série |
| **Casar leitor**: gravar a chave do console num firmware stock | Samsung, BenQ, Hitachi (corrige o checksum), Lite-On Phat | ✅ confere a chave lida de volta |
| Detectar o leitor pelo **X360USB PRO** no Windows 11 | todos | ✅ no simulador · falta testar no seu adaptador |
| **Ler a flash (dump)** pelo X360USB PRO, 2 leituras comparadas | Lite-On Phat (DG-16D2S) | ✅ testado no X360USB PRO 2 |
| Intro com **CK3i** (liga/desliga o drive e pega a janela da partida) | LTU2 azul (controlador de Phat) | ✅ testado no X360USB PRO2 |
| Reconhecer LTU / LTU2 (modelo e chave) | LTU2 | ✅ dump real reconhecido |
| **Key C/R (LTU2)**: casar a placa com outro console (key.bin + C-R.bin do J-Runner) | LTU2 | ✅ testado no X360USB PRO2 |
| Dump de BenQ e Samsung (unlock + leitura) | — | próximo |
| Gravar a flash (apagar, conferir 0xFF, gravar, conferir) | Lite-On Phat / LTU2 azul | ✅ testado no X360USB PRO2 (LTU2 regravada e conferida) |
| Lite-On Slim 0225/0401/1071 (segunda criptografia do setor de chave) | — | etapa 2 |
| Adaptador próprio RetroFlash (RP2040) | — | etapa 3 |

## Gerar o RetroFlash360.exe (uma vez só)

**Opção A, no próprio PC com Windows 11:**
1. Instale o **Python 3.12+** (python.org, marque "Add to PATH").
2. Dê dois cliques em **`gerar_exe.bat`**.
3. Pronto: `dist\RetroFlash360.exe`. Esse .exe roda sozinho e pode ser copiado para qualquer PC
   com Windows 10/11. Ele usa o WebView2, que já vem no Windows 11, e o driver WinUSB.

**Opção B, sem instalar nada:** suba esta pasta num repositório do GitHub (pode ser na
organização portretrogames, privado). A ação `.github/workflows/exe.yml` gera o .exe sozinha;
ele aparece em *Releases* do repositório: cada versão nova (`__version__`) vira uma release com o .exe.

Para testar sem gerar o .exe: `instalar.bat` e depois `iniciar.bat`.

### X360USB PRO no Windows 11 (sem o driver antigo)

1. Ligue o X360USB PRO.
2. Abra o **Zadig** (zadig.akeo.ie) → *Options → List All Devices*.
3. Escolha **"X360USB PRO 64"** (USB ID `11D4 8333`) → **WinUSB** → *Replace Driver*.
   Não mexa nas outras duas funções dele (`11D4 8335` hub e `11D4 8336` armazenamento).
4. Pronto: a aba **Leitor** (ou `retroflash detectar`) já fala com ele.

## Ubuntu (testes com o X360USB PRO)

```sh
sh linux/instalar_ubuntu.sh     # uma vez: dependências + regra udev do adaptador
sh linux/iniciar_ubuntu.sh      # abre a mesma tela do Windows
```
No Ubuntu não precisa de Zadig: a regra udev libera o adaptador para o seu usuário.
Não deixe o JungleFlasher/Wine ou outro programa usando o adaptador ao mesmo tempo.

## Linha de comando

```bat
:: identificar um ou vários arquivos (a biblioteca reconhece os Lite-On)
python -m retroflash360 analisar dump.bin --biblioteca "C:\JungleFlasher\Stock firmware"

:: chave do console a partir do KV ou da NAND
python -m retroflash360 chave-kv KV_dec.bin
python -m retroflash360 chave-kv nanddump.bin --cpukey 0123...CDEF --salvar key.bin

:: casar: chave do console num firmware stock do leitor de troca
python -m retroflash360 casar --destino orig59.bin --chave-de KV_dec.bin --saida casado.bin

:: ler a flash do leitor (Lite-On Phat) — só leitura, 2 leituras comparadas
python -m retroflash360 dump --saida dump_cliente.bin --biblioteca "C:\JungleFlasher\Stock firmware"

:: detectar o leitor no X360USB PRO (ou simular com os .bin do JungleFlasher)
python -m retroflash360 detectar
python -m retroflash360 detectar --simular "C:\JungleFlasher\drive"
```

## Testes

```bat
set RETROFLASH_JF=C:\caminho\para\JungleFlasher
python -m pytest
```

Os testes usam os arquivos reais da pasta do JungleFlasher (stocks, `drive\`, `Extracts-…`).

## Aviso

O programa não traz firmware nenhum: ele lê os stocks que você já tem. O foco é **reparo**
(identificar, fazer backup, recuperar a chave e casar leitor de troca). Faça sempre backup
do dump original antes de gravar qualquer coisa.
