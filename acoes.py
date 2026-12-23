#!/usr/bin/env python3
"""Catálogo de ações indexadas do lanscan.

Cada ação tem: id, rótulo, risco, serviços/portas onde aparece, pacotes
necessários, comando (função que monta o argv) e uma nota de estudo.

Risco é o que decide a confirmação:
  1 passivo     - só leitura, roda direto;
  2 ativo       - tenta autenticação ou mexe em algo, pede confirmação;
  3 barulhento  - flood / brute / ataque de verdade, confirma com aviso.

Nada aqui roda sem passar por executar()/confirmar() da interface.
"""

import os
import shutil

RISCO_NOME = {1: "passivo", 2: "ativo", 3: "barulhento"}
RISCO_COR = {1: "green", 2: "yellow", 3: "red"}


def _sh(s):
    return ["sh", "-c", s]


def _nmap(ip, porta, scripts=None, extra=()):
    cmd = ["nmap", "-Pn", "-sV", "--version-light"]
    if scripts:
        cmd += ["--script", scripts]
    cmd += list(extra) + ["-p", str(porta), ip]
    return cmd


def _hydra(servico, porta, ip, ctx):
    """Tentativa com usuários/senhas locais (listas embutidas)."""
    base = ctx["listas"]
    return _sh(
        f'cd "{base}" && hydra -L usuarios.txt -P senhas.txt -t 4 -f -V '
        f'{ip} -s {porta} {servico}'
    )


def _combos(servico, porta, ip, ctx):
    """Pares usuário:senha padrão de fábrica."""
    base = ctx["listas"]
    return _sh(f'cd "{base}" && hydra -C combos.txt -t 4 -f -V {ip} -s {porta} {servico}')


def _mongo(expr, ip, porta):
    """Shell do Mongo: usa mongosh se existir, senão o mongo clássico."""
    exe = shutil.which("mongosh") or shutil.which("mongo") or "mongosh"
    return [exe, "--quiet", "--host", ip, "--port", str(porta), "--eval", expr]


def _ftp_anon(ip, porta, ctx):
    return _sh(
        f'curl -s --max-time 8 ftp://anonymous:a@FTP@ANON@a@{ip}:{porta}/ || true'
    )


PAINEIS = (
    "admin admin/ admin/index.html manager/html cgi-bin/ status server-status "
    "phpmyadmin/ wp-admin/ login login.html dashboard api/ .git/HEAD"
).split()


def _paineis(ip, porta, ctx):
    return _sh(
        "for p in " + " ".join(PAINEIS) + "; do "
        f'c=$(curl -sk -o /dev/null -w "%{{http_code}}" --max-time 4 '
        f'"http://{ip}:{porta}/$p"); '
        '[ "$c" != "404" ] && [ "$c" != "000" ] && echo "$c /$p"; done; true'
    )


ACOES = [
    # ------------------------------------------------ genéricas (qualquer porta)
    dict(id="banner", rotulo="Banner bruto (socket)", risco=1, serv=("*",),
         pacotes=("nc",), nota="Abre a conexão e mostra o que o serviço fala.",
         cmd=lambda ip, p, c: _sh(f"timeout 4 nc -v {ip} {p} < /dev/null")),
    dict(id="sv", rotulo="Versão/serviço (nmap -sV)", risco=1, serv=("*",),
         pacotes=("nmap",), nota="Identifica produto e versão sem scripts extras.",
         cmd=lambda ip, p, c: _nmap(ip, p)),
    dict(id="scr", rotulo="Scripts nmap do serviço", risco=1, serv=("*",),
         pacotes=("nmap",), nota="Roda os scripts padrão que casam com a porta.",
         cmd=lambda ip, p, c: _nmap(ip, p, scripts="default,version")),

    # ------------------------------------------------ web
    dict(id="hdr", rotulo="Cabeçalhos HTTP", risco=1, serv=("http", "https"),
         pacotes=("curl",), nota="Cabeçalhos de resposta, cookies e tecnologias.",
         cmd=lambda ip, p, c: _sh(f"curl -skiI --max-time 8 http://{ip}:{p}/ | head -40")),
    dict(id="ww", rotulo="Tecnologias (whatweb)", risco=1, serv=("http", "https"),
         pacotes=("whatweb",), nota="Assinaturas de CMS, servidor e framework.",
         cmd=lambda ip, p, c: ["whatweb", "-q", "--no-errors", f"http://{ip}:{p}/"]),
    dict(id="robots", rotulo="robots.txt", risco=1, serv=("http", "https"),
         pacotes=("curl",), nota="Caminhos que o site pede para não indexar.",
         cmd=lambda ip, p, c: _sh(f"curl -s --max-time 6 http://{ip}:{p}/robots.txt")),
    dict(id="metodos", rotulo="Métodos HTTP permitidos", risco=1, serv=("http", "https"),
         pacotes=("curl",), nota="OPTIONS mostra verbos aceitos (PUT, DELETE etc.).",
         cmd=lambda ip, p, c: _sh(f"curl -sk -i -X OPTIONS --max-time 6 http://{ip}:{p}/")),
    dict(id="tls", rotulo="Certificado TLS", risco=1, serv=("https",),
         pacotes=("openssl",), nota="Emissor, validade e nomes do certificado.",
         cmd=lambda ip, p, c: _sh(
             f"timeout 8 openssl s_client -connect {ip}:{p} -servername {ip} </dev/null "
             "2>/dev/null | openssl x509 -noout -subject -issuer -dates -ext subjectAltName")),
    dict(id="paineis", rotulo="Painéis conhecidos", risco=1, serv=("http", "https"),
         pacotes=("curl",), nota="Testa 20 caminhos de administração comuns.",
         cmd=_paineis),
    dict(id="nikto", rotulo="nikto (varredura web)", risco=3, serv=("http", "https"),
         pacotes=("nikto",), nota="Muitas requisições; pode demorar minutos.",
         cmd=lambda ip, p, c: ["nikto", "-host", f"http://{ip}:{p}", "-nointeractive"]),

    # ------------------------------------------------ ssh
    dict(id="ssh-algos", rotulo="Algoritmos SSH", risco=1, serv=("ssh",),
         pacotes=("nmap",), nota="Kex, cifras e MACs que o servidor aceita.",
         cmd=lambda ip, p, c: _nmap(ip, p, scripts="ssh2-enum-algos,ssh-hostkey")),
    dict(id="ssh-auth", rotulo="Métodos de autenticação SSH", risco=1, serv=("ssh",),
         pacotes=("nmap",), nota="Diz se aceita senha, chave ou teclado.",
         cmd=lambda ip, p, c: _nmap(ip, p, scripts="ssh-auth-methods")),
    dict(id="hydra-ssh", rotulo="Força SSH (usuários/senhas locais)", risco=2,
         serv=("ssh",), pacotes=("hydra",),
         nota="Listas embutidas, 4 tarefas, para no primeiro acerto.",
         cmd=lambda ip, p, c: _hydra("ssh", p, ip, c)),
    dict(id="combos-ssh", rotulo="Credenciais padrão SSH", risco=2, serv=("ssh",),
         pacotes=("hydra",), nota="admin/admin, root/root, pi/raspberry etc.",
         cmd=lambda ip, p, c: _combos("ssh", p, ip, c)),

    # ------------------------------------------------ ftp / telnet
    dict(id="ftp-anon", rotulo="FTP anônimo", risco=1, serv=("ftp",),
         pacotes=("curl",), nota="Tenta anonymous e lista a raiz.",
         cmd=_ftp_anon),
    dict(id="hydra-ftp", rotulo="Força FTP", risco=2, serv=("ftp",),
         pacotes=("hydra",), nota="Listas embutidas.",
         cmd=lambda ip, p, c: _hydra("ftp", p, ip, c)),
    dict(id="hydra-telnet", rotulo="Força telnet", risco=2, serv=("telnet",),
         pacotes=("hydra",), nota="Listas embutidas.",
         cmd=lambda ip, p, c: _hydra("telnet", p, ip, c)),

    # ------------------------------------------------ smb / rdp / vnc
    dict(id="smb-os", rotulo="SMB: sistema e domínio", risco=1, serv=("smb",),
         pacotes=("nmap",), nota="Domínio, nome e versão do Windows/Samba.",
         cmd=lambda ip, p, c: _nmap(ip, p, scripts="smb-os-discovery,smb-security-mode")),
    dict(id="smb-shares", rotulo="SMB: compartilhamentos", risco=1, serv=("smb",),
         pacotes=("nmap",), nota="Lista shares e permissões.",
         cmd=lambda ip, p, c: _nmap(ip, p, scripts="smb-enum-shares,smb-enum-users")),
    dict(id="smb-null", rotulo="SMB: sessão nula/guest", risco=1, serv=("smb",),
         pacotes=("smbclient",), nota="Lista com -N (sem senha).",
         cmd=lambda ip, p, c: _sh(f"timeout 8 smbclient -L //{ip} -N 2>&1 | head -30")),
    dict(id="hydra-smb", rotulo="Força SMB", risco=2, serv=("smb",),
         pacotes=("hydra",), nota="Listas embutidas.",
         cmd=lambda ip, p, c: _hydra("smb", p, ip, c)),
    dict(id="rdp-info", rotulo="RDP: domínio e versão", risco=1, serv=("rdp",),
         pacotes=("nmap",), nota="NTLM info sem autenticar.",
         cmd=lambda ip, p, c: _nmap(ip, p, scripts="rdp-ntlm-info,rdp-enum-encryption")),
    dict(id="hydra-rdp", rotulo="Força RDP", risco=2, serv=("rdp",),
         pacotes=("hydra",), nota="Cuidado: tentativa errada pode bloquear conta.",
         cmd=lambda ip, p, c: _hydra("rdp", p, ip, c)),
    dict(id="vnc-info", rotulo="VNC: versão e autenticação", risco=1, serv=("vnc",),
         pacotes=("nmap",), nota="Mostra se o VNC exige senha.",
         cmd=lambda ip, p, c: _nmap(ip, p, scripts="vnc-info,realvnc-auth-bypass")),
    dict(id="hydra-vnc", rotulo="Força VNC", risco=2, serv=("vnc",),
         pacotes=("hydra",), nota="Senhas curtas caem rápido; sem senha o hydra avisa.",
         cmd=lambda ip, p, c: _hydra("vnc", p, ip, c)),

    # ------------------------------------------------ bancos
    dict(id="mysql-info", rotulo="MySQL: versão", risco=1, serv=("mysql",),
         pacotes=("nmap",), nota="Banner e capacidades do servidor.",
         cmd=lambda ip, p, c: _nmap(ip, p, scripts="mysql-info,mysql-enum")),
    dict(id="hydra-mysql", rotulo="Força MySQL", risco=2, serv=("mysql",),
         pacotes=("hydra",), nota="Listas embutidas.",
         cmd=lambda ip, p, c: _hydra("mysql", p, ip, c)),
    dict(id="pg-info", rotulo="PostgreSQL: versão", risco=1, serv=("postgres",),
         pacotes=("nmap",), nota="Versão sem autenticar.",
         cmd=lambda ip, p, c: _nmap(ip, p, scripts="pgsql-brute")),
    dict(id="mssql-info", rotulo="MSSQL: versão", risco=1, serv=("mssql",),
         pacotes=("nmap",), nota="NTLM info do serviço.",
         cmd=lambda ip, p, c: _nmap(ip, p, scripts="ms-sql-info,ms-sql-ntlm-info")),

    # ------------------------------------------------ nosql / cache / buscas
    dict(id="redis-ping", rotulo="Redis: PING sem senha", risco=1, serv=("redis",),
         pacotes=("redis-tools",), nota="Se responder PONG, está aberto.",
         cmd=lambda ip, p, c: _sh(f"redis-cli -h {ip} -p {p} --no-auth-warning ping")),
    dict(id="redis-info", rotulo="Redis: INFO e CONFIG", risco=1, serv=("redis",),
         pacotes=("redis-tools",), nota="Versão, memória, caminho do dump.",
         cmd=lambda ip, p, c: _sh(
             f"redis-cli -h {ip} -p {p} --no-auth-warning info; "
             f"redis-cli -h {ip} -p {p} --no-auth-warning config get dir dbfilename")),
    dict(id="mongo-ver", rotulo="MongoDB: versão sem auth", risco=1, serv=("mongo",),
         pacotes=("mongo",), nota="Se listar, o banco está sem autenticação.",
         cmd=lambda ip, p, c: _mongo("db.version()", ip, p)),
    dict(id="mongo-dbs", rotulo="MongoDB: bancos e coleções", risco=1, serv=("mongo",),
         pacotes=("mongo",), nota="listDatabases + contagem de coleções.",
         cmd=lambda ip, p, c: _mongo(
             "db.adminCommand({listDatabases:1}).databases.forEach(d=>print(d.name))", ip, p)),
    dict(id="memcached", rotulo="Memcached: stats", risco=1, serv=("memcached",),
         pacotes=("nc",), nota="Estatísticas; se responder, está exposto.",
         cmd=lambda ip, p, c: _sh(f"printf 'stats\\r\\nquit\\r\\n' | timeout 5 nc {ip} {p}")),
    dict(id="es-health", rotulo="Elasticsearch: saúde", risco=1, serv=("elastic",),
         pacotes=("curl",), nota="Cluster, nós e versão.",
         cmd=lambda ip, p, c: _sh(
             f"curl -s --max-time 6 'http://{ip}:{p}/_cluster/health?pretty'; "
             f"curl -s --max-time 6 'http://{ip}:{p}/'")),
    dict(id="es-indices", rotulo="Elasticsearch: índices", risco=1, serv=("elastic",),
         pacotes=("curl",), nota="Índices e tamanho — costuma ter dado sensível.",
         cmd=lambda ip, p, c: _sh(f"curl -s --max-time 8 'http://{ip}:{p}/_cat/indices?v' | head -30")),

    # ------------------------------------------------ containers / diretórios / arquivos
    dict(id="docker-ver", rotulo="Docker API: versão", risco=1, serv=("docker",),
         pacotes=("curl",), nota="API aberta = controle de containers.",
         cmd=lambda ip, p, c: _sh(f"curl -s --max-time 6 http://{ip}:{p}/version")),
    dict(id="docker-ct", rotulo="Docker API: containers e imagens", risco=1, serv=("docker",),
         pacotes=("curl",), nota="Lista containers e imagens em execução.",
         cmd=lambda ip, p, c: _sh(
             f"curl -s --max-time 6 http://{ip}:{p}/containers/json; "
             f"curl -s --max-time 6 http://{ip}:{p}/images/json | head -20")),
    dict(id="ldap-anon", rotulo="LDAP: consulta anônima", risco=1, serv=("ldap",),
         pacotes=("ldap-utils",), nota="RootDSE anônimo revela naming contexts.",
         cmd=lambda ip, p, c: _sh(
             f"ldapsearch -x -H ldap://{ip}:{p} -s base -b '' namingContexts "
             "2>&1 | head -20")),
    dict(id="nfs-exp", rotulo="NFS: exports", risco=1, serv=("nfs",),
         pacotes=("nfs-common",), nota="Diretórios exportados (showmount).",
         cmd=lambda ip, p, c: _sh(f"timeout 8 showmount -e {ip} 2>&1")),
    dict(id="rsync-list", rotulo="rsync: módulos", risco=1, serv=("rsync",),
         pacotes=("rsync",), nota="Módulos publicados sem senha.",
         cmd=lambda ip, p, c: _sh(f"timeout 8 rsync rsync://{ip}:{p}/ 2>&1 | head -20")),

    # ------------------------------------------------ snmp / ipmi / mqtt / rtsp / upnp / adb
    dict(id="snmp-walk", rotulo="SNMP: sysDescr/ifDescr (public)", risco=1, serv=("snmp",),
         pacotes=("snmp",), nota="Community padrão; expõe modelo e interfaces.",
         cmd=lambda ip, p, c: _sh(
             f"timeout 10 snmpwalk -v1 -c public -t 2 -r 1 {ip} 1.3.6.1.2.1.1 "
             f"; timeout 10 snmpwalk -v1 -c public -t 2 -r 1 {ip} 1.3.6.1.2.1.2.2.1.2 "
             "| head -30")),
    dict(id="ipmi-info", rotulo="IPMI: BMC", risco=1, serv=("ipmi",),
         pacotes=("nmap",), nota="Precisa de UDP; no WSL pode falhar.",
         cmd=lambda ip, p, c: _sh(f"nmap -Pn -sU -p{p} --script ipmi-info {ip}")),
    dict(id="mqtt", rotulo="MQTT: tópicos sem auth", risco=1, serv=("mqtt",),
         pacotes=("mosquitto-clients",), nota="Assina # por 3s; muitas vezes vem sem senha.",
         cmd=lambda ip, p, c: _sh(
             f"timeout 6 mosquitto_sub -h {ip} -p {p} -t '#' -v -W 3 2>&1 | head -20")),
    dict(id="rtsp", rotulo="RTSP: métodos", risco=1, serv=("rtsp",),
         pacotes=("nmap",), nota="Câmeras/DVR abertos.",
         cmd=lambda ip, p, c: _nmap(ip, p, scripts="rtsp-methods,rtsp-url-brute")),
    dict(id="upnp-list", rotulo="UPnP: mapeamentos atuais", risco=1, serv=("upnp",),
         pacotes=("miniupnpc",), nota="Se listar, dá para abrir porta no roteador.",
         cmd=lambda ip, p, c: _sh("timeout 10 upnpc -l 2>&1 | head -40")),
    dict(id="adb-connect", rotulo="ADB: conectar sem senha", risco=2, serv=("adb",),
         pacotes=("adb",), nota="adb connect + modelo/versão (depuração aberta).",
         cmd=lambda ip, p, c: _sh(
             f"adb connect {ip}:{p}; sleep 1; adb -s {ip}:{p} shell getprop "
             "ro.product.model; adb -s " + f"{ip}:{p} shell getprop ro.build.version.release")),
]

# ---------------------------------------------------------------- por aparelho

DEV_ACOES = [
    dict(id="ping", rotulo="Ping (4 pacotes)", risco=1, serv=(), pacotes=("ping",),
         nota="Vivo? TTL dá pista de sistema.", cmd=lambda ip, c: ["ping", "-c", "4", "-W", "1", ip]),
    dict(id="tr", rotulo="Traceroute", risco=1, serv=(), pacotes=("traceroute",),
         nota="Caminho até o aparelho.", cmd=lambda ip, c: ["traceroute", "-n", "-w", "1", ip]),
    dict(id="hp-trace", rotulo="hping3: traceroute por TTL/ID", risco=2, serv=(), pacotes=("hping3",),
         nota="Mapa de TTL com ID de IP, diferente do traceroute UDP.",
         cmd=lambda ip, c: ["hping3", "--traceroute", "-V", "-1", ip]),
    dict(id="hp-id", rotulo="hping3: IP ID / idle", risco=2, serv=(), pacotes=("hping3",),
         nota="Sequência de IP ID mostra contador (pistas de SO e NAT).",
         cmd=lambda ip, c: ["hping3", "-1", "--id", "0", "-c", "5", ip]),
    dict(id="hp-ts", rotulo="hping3: timestamp ICMP", risco=2, serv=(), pacotes=("hping3",),
         nota="Uptime relativo pelo timestamp do ICMP.",
         cmd=lambda ip, c: ["hping3", "-1", "--icmptimestamp", "-c", "5", ip]),
    dict(id="hp-mtu", rotulo="hping3: teste de MTU/fragmentação", risco=2, serv=(), pacotes=("hping3",),
         nota="Pacotes 1472+DF revelam MTU real do caminho.",
         cmd=lambda ip, c: ["hping3", "-1", "-c", "3", "-d", "1472", "--df", ip]),
    dict(id="hp-syn", rotulo="hping3: SYN em portas 1-100 (sem handshake)", risco=2,
         serv=(), pacotes=("hping3",),
         nota="Scan semiaberto; bom quando o TCP connect é filtrado.",
         cmd=lambda ip, c: ["hping3", "-S", "-p", "++1", "-c", "100", ip]),
    dict(id="nmap-1000", rotulo="nmap: 1000 portas (com versão)", risco=2, serv=(), pacotes=("nmap",),
         nota="Mais lento e mais visível que a varredura rápida.",
         cmd=lambda ip, c: ["nmap", "-Pn", "-sV", "--version-light", "--top-ports", "1000", ip]),
    dict(id="nmap-todas", rotulo="nmap: todas as portas TCP", risco=2, serv=(), pacotes=("nmap",),
         nota="65 mil portas; vários minutos.",
         cmd=lambda ip, c: ["nmap", "-Pn", "-sV", "--version-light", "-p-", ip]),
    dict(id="vuln", rotulo="nmap: scripts de vulnerabilidade", risco=3, serv=(), pacotes=("nmap",),
         nota="Scripts vuln/cve; barulhento e demorado.",
         cmd=lambda ip, c: ["nmap", "-Pn", "-sV", "--script", "vuln", ip]),
    dict(id="hp-flood-syn", rotulo="hping3: flood SYN (Ctrl+C para)", risco=3, serv=(),
         pacotes=("hping3",), nota="Derruba/estressa o alvo; use porta conhecida.",
         cmd=lambda ip, c: ["hping3", "-S", "--flood", "-V", "-p", str(c.get("porta") or 80), ip]),
    dict(id="hp-flood-icmp", rotulo="hping3: flood ICMP (Ctrl+C para)", risco=3, serv=(),
         pacotes=("hping3",), nota="Flood de ping; bom para medir perda.",
         cmd=lambda ip, c: ["hping3", "-1", "--flood", "-V", ip]),
    dict(id="hp-flood-udp", rotulo="hping3: flood UDP (Ctrl+C para)", risco=3, serv=(),
         pacotes=("hping3",), nota="UDP em porta alta; cuidado com serviços frágeis.",
         cmd=lambda ip, c: ["hping3", "-2", "--flood", "-V", "-p", str(c.get("porta") or 53), ip]),
    dict(id="hp-rand", rotulo="hping3: flood SYN com --rand-source", risco=3, serv=(),
         pacotes=("hping3",), nota="Origem forjada; alvo grande pode reclamar de conntrack.",
         cmd=lambda ip, c: ["hping3", "-S", "--flood", "--rand-source", "-p", str(c.get("porta") or 80), ip]),
]


def do_servico(serv, porta):
    """Ações de porta aplicáveis ao serviço."""
    return [
        a for a in ACOES
        if "*" in a["serv"] or (serv and (serv in a["serv"] or "*" in a["serv"]))
    ]


def do_aparelho():
    return list(DEV_ACOES)


def risco_de(a):
    return RISCO_NOME.get(a["risco"], "?")


def avaliar_portas(portas):
    """Risco agregado de um aparelho pelas portas abertas (para o painel)."""
    altas = {21, 23, 139, 445, 1433, 3306, 3389, 5432, 5555, 5900, 6379, 27017, 2375, 11211, 9200, 623, 161}
    medias = {22, 80, 8080, 8443, 2049, 873}
    p = {x["porta"] for x in portas}
    if p & altas:
        return 3
    if p & medias:
        return 2
    return 1


def app_dir():
    return os.path.dirname(os.path.abspath(__file__))
