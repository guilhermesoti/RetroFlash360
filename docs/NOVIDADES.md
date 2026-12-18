## RetroFlash 360 — Retrogames Patos de Minas

Baixe o **RetroFlash360.exe** abaixo e rode. Não precisa instalar nada (Windows 10/11).
Na primeira vez, se aparecer "O Windows protegeu o computador": *Mais informações → Executar assim mesmo*.
Driver do X360USB PRO / PRO 2: Zadig → **X360USB PRO 64** (`11D4 8333`) → **WinUSB** (uma vez só).

### Novo na 0.6.1: chave aparece no Read mesmo sem a pasta de referência
- Correção: no .exe recém-aberto (sem a pasta de firmwares escolhida em Opções), o Read de um Lite-On
  (LTU2, LTU, DG-16D2S) não mostrava a DVD key. Agora o programa reconhece esses firmwares pelas assinaturas do
  JungleFlasher, sem precisar da pasta. Conferido no dump real da LTU2 1532 gravada hoje: chave 611175D7… [ok].
- A pasta de referência (Opções) continua servindo para o "Target automático".

### Novo na 0.6.0: SlimKey e Write de Lite-On Slim (DG-16D4S)
- DVDKey 32 → **SlimKey**: lê a chave de um Lite-On Slim **stock** (DG-16D4S 9504/0272/0225/0401/1071 e
  DG-16D5S) **sem gravar nada no drive**. Faz o Unlock, a intro vendor, lê a chave, pede ao próprio drive que a
  confirme e lê o setor de chave e o serial pelo canal seguro. Salva Key.bin, Inquiry.bin, Identify.bin,
  Serial.bin e Dummy.bin na pasta do serviço; o Dummy vai para o Source. Com o CK3i, a intro é automática.
- Conferido com o Dummy.bin real de um 0225 do JungleFlasher: os arquivos saem byte a byte iguais (só o
  0x1F000 difere, que no JF é lixo de memória).
- **Setor de chave criptografado (0225/0401/1071)**: o FirmwareTool agora mostra a chave desses firmwares
  (descriptografada com o serial do próprio drive). Os D4S stock são reconhecidos mesmo sem biblioteca.
- **Spoof de Slim**: Source = Dummy do SlimKey, Target = firmware D4S stock da mesma revisão. Copia o setor
  de chave, o serial e as marcas, e confere que a chave sai do Target.
- **Write de D4S** (placa desbloqueada), no mesmo procedimento do JF: apaga, grava, confere lendo os 256 KB de
  volta (dump online), devolve o setor 0x3E000 original e pede ao drive que confirme a chave. Placa ainda
  travada (SPI 0x8C) é recusada sem tocar na flash.
- **Conferir chave no drive**: pergunta ao drive ligado se a chave do Source é a dele, sem ler nem gravar a
  flash. Testado no X360USB PRO2: a LTU2 (DG-16D5S 1532) aceitou a chave do console 064241424343 e recusou
  uma chave errada.
- SlimKey e Write de D4S foram testados no simulador e com os arquivos reais do JF; falta testar num Slim de verdade.

### Novo na 0.5.1: a placa fica igual ao leitor original do console
- O Key C/R lê no KV do console a identificação do leitor original (Osig, ex.: `PLDS DG-16D5S 1532`) e escolhe
  a base LTU2 do mesmo modelo na pasta `JungleFlasher\firmware`. Só troca a base se o backup da placa não tiver
  dados próprios (no teste, o dump era idêntico ao LTU2-0500 do pacote fora C/R e chave).
- Testado no X360USB PRO2: LTU2 azul gravada com LTU2-1532 + C/R + chave do console 064241424343; depois de
  religar, o drive responde **PLDS DG-16D5S 1532**, igual ao leitor original do console.
- Correção: "Detectar leitor" aceitava só status diferente de 0x00; um leitor ATAPI recém-ligado responde 0x00.

### Novo na 0.5.0: Key C/R (LTU2), casar a placa com outro console
- FirmwareTool 32 → **Key C/R (LTU2)…**: escolha a pasta `Extracts-<serial>` do J-Runner (`key.bin` + `C-R.bin`).
  A base é o **backup da própria placa** (Read), então só mudam a área de C/R (0x2D900) e os 16 bytes da chave.
- Se a pasta tiver `KV_dec.bin`, o programa confere se o `key.bin` é mesmo daquele console.
- Testado no X360USB PRO2: LTU2 azul casada com o console 064241424343 (Corona 4GB). Read final: chave do
  console e C-R.bin dentro da placa, idêntica ao Target gravado.
- Chave do console também conferida pela NAND inteira (48 MB, Corona) + CPU key.

### Novo na 0.4.1 (gravação comprovada no X360USB PRO2: LTU2 azul regravada e conferida)
- **Write confere o apagado**: depois do erase, lê páginas dos 4 bancos e só grava se estiverem vazias (0xFF).
  Antes, se o erase falhasse sem avisar e os dados fossem iguais, a conferência passaria do mesmo jeito.
- **Backup obrigatório**: o Write só roda se já existe o `dump_original.bin` desse drive na pasta do serviço
  (o Lite-On Erase continua como exceção, porque nele não dá para ler antes).
- **CK3i automático**: se a Intro direta for recusada e houver CK3i ligado, ele religa o drive sozinho.
  Para não usar, desmarque a opção na aba MTK Flash 32.
- **registro.txt** em cada pasta de serviço, com data e hora de cada passo.

Teste real (LTU2 0500): Read 19,5 s · Write (apaga + confere + grava + confere) 20 s · Read final idêntico ao backup.

### Novo na 0.4.0 (testado no X360USB PRO2 + CK3i com uma LTU2 azul)
- **CK3i**: aba MTK Flash 32 → "Usar CK3i". O programa desliga o drive, liga e manda a Intro no instante em que
  ele fica pronto (~130 ms). Foi assim que a LTU2 azul entrou no modo vendor e foi lida (2 leituras iguais).
  A chave de energia do PRO2 tem de estar em **CK3**. No Windows o CK3i também precisa do WinUSB (Zadig, `11D4 8339`).
- Botões **Ligar drive / Desligar drive** pelo CK3i.
- Reconhece firmware **LTU e LTU2** (modelo e chave) usando a pasta `JungleFlasher\firmware`.
- **Restaurar backup** (FirmwareTool 32): Target = o próprio dump, para regravar o mesmo drive.
- Depois de gravar, só trava o SPI de novo se a flash veio travada.

### Correção na 0.3.2 (testada no X360USB PRO2 com Hitachi DL10N)
- **Detectar leitor**: o INQUIRY agora usa o byte de controle 0xC0, como o JungleFlasher. Sem ele os leitores do
  Xbox 360 recusam o comando (erro 0x54).
- Ubuntu: regra udev pelo grupo `plugdev`.

### Correção na 0.3.1
- **Botões travando** (Refresh, Intro, Read, Write, Outro): corrigido. Era uma trava interna que esperava por ela mesma.
- Se o adaptador não responder, o erro aparece no log em até 3 s em vez de congelar a tela.
- Ubuntu: pasta `linux/` com regra udev e scripts para rodar pelo código-fonte.

### Novo na 0.3.0
- **Tela no formato do JungleFlasher**: DVDKey 32, FirmwareTool 32 (Source/Target/Spoof), MTK Flash 32, Opções e log embaixo.
- **Faixa "Próximo passo"** no topo: diz sempre o que fazer agora.
- **Read (backup)** cria uma pasta do serviço (data + modelo + serial) com `dump_original.bin`, carrega o dump no **Source**
  e já carrega no **Target** o stock do mesmo modelo (o mais parecido com o dump).
- **Spoof Source → Target** com conferência da chave.
- **Write** e **Lite-On Erase + Write** para Lite-On Phat: destrava SPI, apaga, grava, **lê de volta e compara**, trava SPI.
  O Write só libera com o Spoof feito (chave do Target = chave do Source).

### Como fica o serviço (Lite-On Phat)
1. MTK Flash 32 → **Read (backup)**.
2. FirmwareTool 32 → conferir Source/Target → **Spoof Source → Target**.
3. MTK Flash 32 → **Lite-On Erase + Write** (stock) ou **Write** (já liberado) → desligar/ligar quando o log pedir.

### Ainda não
- DVDKey/SlimKey (chave direto do Lite-On stock), BenQ, Samsung e Hitachi pelo adaptador, Lite-On Slim.
