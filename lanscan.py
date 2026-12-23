#!/usr/bin/env python3
"""lanscan: motor da varredura e versão simples, com menus numerados (Kali Linux e Kali no WSL).

Uso:
  lanscan                 tela completa (rede + lista ARP + menus)
  lanscan 192.168.1.50    vai direto pro aparelho
  lanscan -i              só o painel de informações da rede
  lanscan -h              ajuda
Use SOMENTE em rede sua ou com autorização por escrito.
"""
import concurrent.futures as cf
import datetime as dt
import ipaddress
import json
import os
import pwd
import re
import shutil
import socket
import subprocess
import sys
import xml.etree.ElementTree as ET

from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

con = Console(record=True)
WIN = "/mnt/c/Windows/System32/"
RED = "#d6281e"

# ---------------------------------------------------------------- utilidades

def run(cmd, timeout=60, show=True, enc="utf-8"):
    """Roda e devolve a saída. Mostra o comando (pra estudar)."""
    if show:
        con.print(f"[dim]$ {' '.join(cmd)}[/dim]")
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)
        return r.stdout.decode(enc, "replace") + r.stderr.decode(enc, "replace")
    except subprocess.TimeoutExpired:
        return "(tempo esgotado)"
    except FileNotFoundError:
        return f"(comando não encontrado: {cmd[0]})"


def live(cmd):
    """Roda ligado no terminal (ping, traceroute, nc). Ctrl+C volta pro menu."""
    con.print(f"[dim]$ {' '.join(cmd)}[/dim]  [dim](Ctrl+C pra voltar)[/dim]")
    try:
        subprocess.call(cmd)
    except KeyboardInterrupt:
        pass


def spin(msg, fn, *a, **k):
    """Mostra "msg" com um indicador girando enquanto fn(*a, **k) roda. Devolve o que fn devolver."""
    with con.status(f"[bold]{msg}[/bold]", spinner="dots"):
        return fn(*a, **k)


def ask(msg="›"):
    """Lê uma opção do teclado, sem espaços e em minúsculas. Ctrl+C ou Ctrl+D valem "q" (sair)."""
    try:
        return con.input(f"[bold {RED}]{msg}[/] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return "q"


def pause():
    """Espera um Enter, para dar tempo de ler o resultado antes de limpar a tela."""
    ask("\\[Enter] volta")


def home_dir():
    """Pasta, uid e gid de quem chamou o sudo. Sem isto os relatórios iriam para /root e com dono root."""
    u = os.environ.get("SUDO_USER")
    if u:
        p = pwd.getpwnam(u)
        return p.pw_dir, p.pw_uid, p.pw_gid
    return os.path.expanduser("~"), os.getuid(), os.getgid()


def save_report(nome):
    """Grava em ~/lanscan/ tudo o que apareceu na tela (o Console é criado com record=True)."""
    h, uid, gid = home_dir()
    d = os.path.join(h, "lanscan")
    os.makedirs(d, exist_ok=True)
    f = os.path.join(d, f"{dt.datetime.now():%Y%m%d-%H%M%S}-{nome}.txt")
    with open(f, "w") as fh:
        fh.write(con.export_text(clear=False))
    os.chown(d, uid, gid)
    os.chown(f, uid, gid)
    con.print(f"✅ Relatório salvo: [bold]{f}[/bold]")

# ---------------------------------------------------------------- rede local

def default_iface():
    """Interface e gateway da rota padrão de menor métrica. (None, None) se não houver rede."""
    out = run(["ip", "-j", "route", "show", "default"], show=False)
    try:
        rotas = sorted(json.loads(out), key=lambda r: r.get("metric", 0))
        return rotas[0]["dev"], rotas[0]["gateway"]
    except Exception:
        return None, None


def iface_info(dev):
    """IP, máscara, rede, MAC, MTU e IPv6 global de uma interface, lidos de "ip -j addr"."""
    out = json.loads(run(["ip", "-j", "addr", "show", dev], show=False))[0]
    v4 = [a for a in out.get("addr_info", []) if a["family"] == "inet"]
    v6 = [a["local"] for a in out.get("addr_info", [])
          if a["family"] == "inet6" and a.get("scope") == "global"]
    ip = v4[0]["local"] if v4 else "?"
    pfx = v4[0]["prefixlen"] if v4 else 24
    net = ipaddress.ip_network(f"{ip}/{pfx}", strict=False)
    return dict(dev=dev, ip=ip, prefix=pfx, mask=str(net.netmask), net=str(net),
                mac=out.get("address", "?"), mtu=out.get("mtu"), v6=v6,
                hosts=net.num_addresses - 2, bcast=str(net.broadcast_address))


def win_cmd(exe, *args, timeout=8):
    """Roda um .exe do Windows de dentro do WSL. Fora do WSL devolve "" e o resto do programa segue normal."""
    path = WIN + exe
    if not os.path.exists(path):
        return ""
    return run([path, *args], timeout=timeout, show=False, enc="cp850")


def win_dns(ip):
    """DNS real do Windows (o resolv.conf do WSL aponta pro proxy 10.255.255.254)."""
    txt = win_cmd("ipconfig.exe", "/all")
    for bloco in re.split(r"\r?\n(?=\S)", txt):
        if ip not in bloco:
            continue
        dns, pegando = [], False
        for ln in bloco.splitlines():
            if re.search(r"Servidores DNS|DNS Servers", ln):
                pegando = True
                dns += re.findall(r"[\d.]{7,15}|[0-9a-f:]{6,}", ln.split(":", 1)[1])
            elif pegando and re.match(r"^\s{20,}\S", ln) and ":" not in ln.strip()[:4]:
                dns += re.findall(r"[\d.]{7,15}", ln)
            elif pegando:
                pegando = False
        return dns
    return []


def win_wifi():
    """Dados do Wi-Fi (SSID, BSSID, sinal, canal, segurança) pelo netsh. Aceita Windows em português e em inglês."""
    txt = win_cmd("netsh.exe", "wlan", "show", "interfaces")
    d = {}
    for ln in txt.splitlines():
        if ":" not in ln:
            continue
        k, v = [x.strip() for x in ln.split(":", 1)]
        kl = k.lower()
        if kl == "ssid":
            d["ssid"] = v
        elif kl == "bssid" or kl.startswith("ap bssid"):
            d["bssid"] = v
        elif kl.startswith("sinal") or kl.startswith("signal"):
            d["sinal"] = v
        elif kl.startswith("canal") or kl.startswith("channel"):
            d["canal"] = v
        elif ("rádio" in kl or "radio" in kl) and v:
            d["radio"] = v
        elif kl.startswith("autentica") or kl.startswith("authentication"):
            d["auth"] = v
        elif "recep" in kl or "receive rate" in kl:
            d["vel"] = v
    return d


def public_ip():
    """IP público, operadora e cidade. ATENÇÃO: é a única função que consulta um serviço externo (ipinfo.io)."""
    out = run(["curl", "-s", "--max-time", "4", "https://ipinfo.io/json"], show=False)
    try:
        j = json.loads(out)
        return f"{j.get('ip')}  ·  {j.get('org', '')}  ·  {j.get('city', '')}/{j.get('region', '')}"
    except Exception:
        return "sem internet?"


def other_ifaces(dev):
    """Lista as outras interfaces com IPv4 (VPN, Docker etc.), para não confundir com a rede principal."""
    out = json.loads(run(["ip", "-j", "addr"], show=False))
    res = []
    for i in out:
        if i["ifname"] in (dev, "lo", "loopback0"):
            continue
        for a in i.get("addr_info", []):
            if a["family"] == "inet":
                res.append(f"{i['ifname']} {a['local']}/{a['prefixlen']}")
    return res


def mac_vendor(mac):
    """Fabricante pelo início do MAC (OUI). Se o bit "administrado localmente" está ligado, o MAC é aleatório."""
    if not mac or mac == "?":
        return ""
    try:
        if int(mac.split(":")[0], 16) & 2:
            return "MAC aleatório (celular/privacidade)"
    except ValueError:
        return ""
    pre = mac.replace(":", "").upper()[:6]
    try:
        with open("/usr/share/ieee-data/oui.csv", errors="replace") as fh:
            for ln in fh:
                if ln[11:17] == pre or f",{pre}," in ln[:20]:
                    return ln.split(",", 3)[2].strip('" ')
    except OSError:
        pass
    return ""


def coletar_rede():
    """Junta tudo o que o painel do topo mostra. As consultas lentas rodam em paralelo."""
    dev, gw = default_iface()
    if not dev:
        con.print("[red]Sem rota padrão. Está conectado na rede?[/red]")
        sys.exit(1)
    info = iface_info(dev)
    info["gw"] = gw
    with cf.ThreadPoolExecutor(4) as ex:
        f_dns = ex.submit(win_dns, info["ip"])
        f_wifi = ex.submit(win_wifi)
        f_pub = ex.submit(public_ip)
        f_gwmac = ex.submit(lambda: (run(["ping", "-c1", "-W1", gw], show=False),
                                     run(["ip", "neigh", "show", gw], show=False))[1])
        info["dns_win"] = f_dns.result()
        info["wifi"] = f_wifi.result()
        info["pub"] = f_pub.result()
        m = re.search(r"lladdr (\S+)", f_gwmac.result())
        info["gwmac"] = m.group(1) if m else "?"
    info["dns_wsl"] = re.findall(r"nameserver\s+(\S+)", (open("/etc/resolv.conf").read() if os.path.exists("/etc/resolv.conf") else ""))
    info["host"] = socket.gethostname()
    info["outras"] = other_ifaces(dev)
    return info


def painel_rede(n):
    """Monta o painel do topo (Rich) a partir do dicionário de coletar_rede()."""
    t = Table.grid(padding=(0, 2))
    t.add_column(style="dim", justify="right")
    t.add_column(style="bold")
    t.add_column(style="dim", justify="right")
    t.add_column(style="bold")
    w = n["wifi"]
    rede = w.get("ssid", "cabo/desconhecida")
    if w.get("sinal"):
        rede += f"  ({w['sinal']}, canal {w.get('canal', '?')}" + (f", {w['radio']}" if w.get("radio") else "") + ")"
    t.add_row("Máquina", n["host"], "Interface", f"{n['dev']}  MTU {n['mtu']}")
    t.add_row("IP", f"{n['ip']}/{n['prefix']}", "MAC", n["mac"])
    t.add_row("Máscara", n["mask"], "Rede", f"{n['net']}  ({n['hosts']} hosts)")
    t.add_row("Gateway", n["gw"], "MAC gateway", f"{n['gwmac']}  {mac_vendor(n['gwmac'])}")
    t.add_row("DNS (Windows)", ", ".join(n["dns_win"]) or "?", "DNS (WSL)", ", ".join(n["dns_wsl"]))
    t.add_row("Wi-Fi", rede, "Segurança", w.get("auth", "?"))
    t.add_row("IP público", n["pub"], "Broadcast", n["bcast"])
    if n["v6"]:
        t.add_row("IPv6", n["v6"][0], "", "")
    if n["outras"]:
        t.add_row("Outras redes", "  ·  ".join(n["outras"]), "", "")
    return Panel(t, title=f"[bold {RED}]LANSCAN[/] · Tristan", border_style=RED, box=box.ROUNDED)

# ---------------------------------------------------------------- descoberta

def nomes(ips, gw):
    """DNS reverso de vários IPs ao mesmo tempo, perguntando direto ao gateway. Devolve {ip: nome}."""
    res = {}
    def rev(ip):
        o = run(["dig", "+short", "+time=1", "+tries=1", "-x", ip, f"@{gw}"], show=False, timeout=4)
        o = o.strip().splitlines()
        return ip, (o[0].rstrip(".") if o and not o[0].startswith(";") else "")
    with cf.ThreadPoolExecutor(16) as ex:
        for ip, nm in ex.map(rev, ips):
            if nm:
                res[ip] = nm
    return res


def netbios(net):
    """Nomes de máquinas Windows/Samba pelo nbtscan. Devolve {ip: nome}."""
    out = run(["nbtscan", "-q", "-s", "|", net], show=False, timeout=20)
    res = {}
    for ln in out.splitlines():
        p = ln.split("|")
        if len(p) >= 2 and p[1].strip():
            res[p[0].strip()] = p[1].strip()
    return res


# --------------------------------------------------------------- tipo de aparelho
# Celular moderno usa MAC aleatório: o fabricante some. As pistas que sobram,
# todas sem pacote cru (WSL mirrored): portas típicas e o nome mDNS (.local).
ANDROID_FAB = ("samsung", "xiaomi", "motorola", "huawei", "oneplus", "oppo", "vivo mobile",
               "realme", "google", "sony mobile", "asustek", "nokia", "zte", "tcl", "honor",
               "positivo", "multilaser", "lg electronics")
PORTAS_TIPO = (62078, 7000, 5555, 8009)


def mdns_nome(ip):
    """Pergunta o nome .local ao próprio aparelho (mDNS, porta 5353). Devolve "" se ele não responder."""
    o = run(["dig", "+short", "+time=1", "+tries=1", "-p", "5353", f"@{ip}", "-x", ip],
            show=False, timeout=4)
    l = [x for x in o.strip().splitlines() if x and not x.startswith(";")]
    return l[0].rstrip(".") if l else ""


def porta_aberta(ip, porta, t=0.7):
    """True se a conexão TCP completa em até t segundos."""
    try:
        with socket.create_connection((ip, porta), timeout=t):
            return True
    except OSError:
        return False


def sondar(d):
    """Coleta as pistas de um aparelho: nome mDNS e quais das PORTAS_TIPO estão abertas."""
    ip = d["ip"]
    return ip, mdns_nome(ip), [p for p in PORTAS_TIPO if porta_aberta(ip, p)]


def classificar(d, mdns="", abertas=()):
    """Palpite do tipo de aparelho. A ordem dos testes importa: da pista mais forte para a mais fraca."""
    v = (d.get("vendor") or "").lower()
    nm = f"{mdns} {d.get('nome', '')}".lower()
    if 62078 in abertas or re.search(r"iphone|ipad", nm):
        return "📱 iPhone/iPad"
    if re.search(r"macbook|imac|mac-?mini|mac-?studio|mac-?pro", nm):
        return "💻 Mac"
    if re.search(r"apple-?tv|homepod", nm):
        return "📺 Apple TV/HomePod"
    if 5555 in abertas:
        return "📱 Android (ADB aberto ⚠️)"
    if re.search(r"android|galaxy|redmi|xiaomi|poco|moto|pixel|samsung|\bsm-", nm):
        return "📱 Android"
    if 8009 in abertas:
        return "📺 Chromecast/Android TV"
    if "apple" in v or 7000 in abertas:
        return "🍎 Apple"
    if any(f in v for f in ANDROID_FAB):
        return "📱 Android provável"
    if "aleatório" in v:
        return "📱 Celular (Android provável)"
    return ""


def descobrir(n):
    """Acha os aparelhos: arp-scan + tabela ARP do kernel, depois fabricante, nome e tipo. Lista ordenada por IP."""
    cmd = ["arp-scan", "-I", n["dev"], "--localnet", "--plain", "-r", "2"]
    out = spin("Varrendo a rede (ARP)...", run, cmd, 60)
    devs = {}
    for ln in out.splitlines():
        p = ln.split("\t")
        if len(p) >= 2 and re.match(r"^\d+\.\d+\.\d+\.\d+$", p[0]):
            devs[p[0]] = dict(ip=p[0], mac=p[1], vendor=(p[2] if len(p) > 2 else ""))
    # junta com a tabela ARP do kernel
    for ln in run(["ip", "neigh", "show", "dev", n["dev"]], show=False).splitlines():
        m = re.match(r"^(\d+\.\d+\.\d+\.\d+) lladdr (\S+)", ln)
        if m and m.group(1) not in devs:
            devs[m.group(1)] = dict(ip=m.group(1), mac=m.group(2), vendor="")
    devs[n["ip"]] = dict(ip=n["ip"], mac=n["mac"], vendor="", eu=True)
    for d in devs.values():
        if not d["vendor"] or "Unknown" in d["vendor"]:
            d["vendor"] = mac_vendor(d["mac"])
    ips = list(devs)
    with cf.ThreadPoolExecutor(2) as ex:
        f1 = ex.submit(nomes, ips, n["gw"])
        f2 = ex.submit(netbios, n["net"])
        rv, nb = spin("Buscando nomes (DNS reverso + NetBIOS)...", lambda: (f1.result(), f2.result()))
    for ip, d in devs.items():
        d["nome"] = nb.get(ip) or rv.get(ip, "")
        d.setdefault("portas", None)
    alvos = [d for d in devs.values() if not d.get("eu")]
    def tudo():
        with cf.ThreadPoolExecutor(32) as ex:
            return list(ex.map(sondar, alvos))
    for ip, md, ab in spin("Identificando aparelhos (mDNS + portas Apple/Android)...", tudo):
        d = devs[ip]
        d["mdns"] = md
        if md and not d["nome"]:
            d["nome"] = md
        d["tipo"] = classificar(d, md, ab)
    return sorted(devs.values(), key=lambda d: ipaddress.ip_address(d["ip"]))


def tabela(devs, n):
    """Monta a tabela de aparelhos da versão simples e do relatório salvo."""
    t = Table(box=box.SIMPLE_HEAVY, header_style=f"bold {RED}")
    for c in ("#", "IP", "MAC", "Fabricante", "Tipo", "Nome", "Portas abertas"):
        t.add_column(c)
    for i, d in enumerate(devs, 1):
        tag = ""
        if d.get("eu"):
            tag = " [cyan](você)[/cyan]"
        elif d["ip"] == n["gw"]:
            tag = " [yellow](gateway)[/yellow]"
        portas = "—" if d["portas"] is None else (
            ", ".join(str(p["porta"]) for p in d["portas"][:8]) or "nenhuma")
        t.add_row(str(i), d["ip"] + tag, d["mac"], d["vendor"][:30], d.get("tipo", ""), d["nome"][:28], portas)
    return t

# ---------------------------------------------------------------- portas

def nmap_xml(args, msg, timeout=900):
    """Roda o nmap com saída XML e devolve a raiz da árvore, ou None se falhar."""
    cmd = ["nmap", *args, "-oX", "-"]
    out = spin(msg, run, cmd, timeout)
    i = out.find("<?xml")
    if i < 0:
        con.print(out[-800:])
        return None
    try:
        return ET.fromstring(out[i:])
    except ET.ParseError:
        return None


def parse_portas(root, ip):
    """Extrai do XML do nmap só as portas abertas de um IP: porta, protocolo, serviço, versão e túnel TLS."""
    res = []
    if root is None:
        return res
    for h in root.findall("host"):
        if h.find("address").get("addr") != ip:
            continue
        for p in h.findall("ports/port"):
            st = p.find("state")
            if st is None or st.get("state") != "open":
                continue
            s = p.find("service")
            res.append(dict(
                porta=int(p.get("portid")), proto=p.get("protocol"),
                servico=s.get("name", "") if s is not None else "",
                produto=" ".join(filter(None, [s.get("product"), s.get("version"), s.get("extrainfo")]))
                if s is not None else "",
                tunnel=s.get("tunnel", "") if s is not None else ""))
    return res


def scan_portas(d, todas=False):
    """Procura portas abertas em um aparelho (as 1000 mais comuns ou todas) e guarda em d["portas"]."""
    args = ["-sT", "-sV", "--version-light", "--open", "-T4", "-n", "-Pn"]
    args += ["-p-"] if todas else ["--top-ports", "1000"]
    root = nmap_xml(args + [d["ip"]], f"Procurando portas abertas em {d['ip']}"
                    + (" (todas as 65535 — demora)" if todas else " (top 1000)") + "...")
    d["portas"] = parse_portas(root, d["ip"])


def scan_todos(devs):
    """As 100 portas mais comuns em todos os aparelhos, em uma única execução do nmap."""
    ips = [d["ip"] for d in devs if not d.get("eu")]
    root = nmap_xml(["-sT", "--open", "-T4", "-n", "-Pn", "--top-ports", "100", *ips],
                    f"Portas top 100 em {len(ips)} aparelhos...")
    for d in devs:
        if not d.get("eu"):
            d["portas"] = parse_portas(root, d["ip"])


# scripts do nmap seguros (só leitura) por serviço
SCRIPTS = {
    "http": "http-title,http-headers,http-server-header,http-methods,http-robots.txt,http-auth-finder",
    "https": "http-title,http-headers,ssl-cert,ssl-enum-ciphers,http-security-headers",
    "ssh": "ssh-hostkey,ssh2-enum-algos,ssh-auth-methods",
    "ftp": "ftp-anon,ftp-syst",
    "telnet": "telnet-encryption,banner",
    "microsoft-ds": "smb-os-discovery,smb-protocols,smb2-security-mode,smb-security-mode",
    "netbios-ssn": "smb-os-discovery,smb-protocols,nbstat",
    "domain": "dns-nsid,dns-recursion,dns-service-discovery",
    "rtsp": "rtsp-methods",
    "upnp": "upnp-info",
    "snmp": "snmp-info,snmp-sysdescr",
    "mysql": "mysql-info",
    "ms-wbt-server": "rdp-ntlm-info,rdp-enum-encryption",
    "vnc": "vnc-info",
    "mqtt": "mqtt-subscribe",
    "smtp": "smtp-commands",
    "ipp": "cups-info",
    "printer": "banner",
}
DICAS = {
    21: "FTP — senha vai em texto puro",
    22: "SSH — acesso remoto criptografado",
    23: "Telnet — tudo em texto puro, evitar",
    53: "DNS — resolve nomes",
    80: "HTTP — página web sem criptografia",
    139: "NetBIOS/SMB antigo — compartilhamento Windows",
    443: "HTTPS — web com TLS",
    445: "SMB — compartilhamento de arquivos Windows",
    554: "RTSP — vídeo ao vivo (câmeras/DVR)",
    1883: "MQTT — IoT/automação, muitas vezes sem senha",
    1900: "UPnP/SSDP — descoberta de aparelhos",
    3389: "RDP — área de trabalho remota do Windows",
    5000: "UPnP/Synology/Flask — depende do aparelho",
    5353: "mDNS — nomes .local",
    8000: "HTTP alternativo (DVR Hikvision usa 8000 pro SDK)",
    8080: "HTTP alternativo / proxy / painel",
    8291: "Winbox — MikroTik",
    8443: "HTTPS alternativo / painel",
    8728: "API MikroTik",
    37777: "DVR/NVR Intelbras/Dahua",
    34567: "DVR genérico (XMeye)",
}


def chave(p):
    """Normaliza o nome do serviço do nmap para escolher os scripts certos (http, https, ssh...)."""
    s = p["servico"]
    if p["tunnel"] == "ssl" and s.startswith("http"):
        return "https"
    if s.startswith("http") and "ssl" not in s:
        return "http"
    if s in ("ssl/http", "https-alt"):
        return "https"
    return s


def eh_web(p):
    """True se vale oferecer as ações de site (cabeçalhos, whatweb, navegador, nikto)."""
    return chave(p) in ("http", "https") or p["porta"] in (80, 443, 8080, 8443, 8000, 8888)


def banner(ip, porta):
    """Conecta e lê 3 s. Se o serviço ficar calado, manda um HEAD HTTP para ver se ele responde."""
    con.print(f"[dim]$ (socket) conecta {ip}:{porta} e lê 3s[/dim]")
    try:
        s = socket.create_connection((ip, porta), timeout=3)
        s.settimeout(3)
        try:
            dado = s.recv(1024)
        except socket.timeout:
            s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            dado = s.recv(1024)
        s.close()
        return dado.decode("utf-8", "replace") or "(conectou, mas não mandou nada)"
    except Exception as e:
        return f"(sem banner: {e})"


def abrir_windows(url):
    """Abre a URL no navegador do Windows (WSL). Fora do WSL só mostra o endereço."""
    ex = WIN + "cmd.exe"
    if os.path.exists(ex):
        con.print(f"[dim]$ cmd.exe /c start {url}[/dim]")
        subprocess.Popen([ex, "/c", "start", "", url], cwd="/mnt/c",
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        con.print("✅ Abri no navegador do Windows.")
    else:
        con.print(f"Abre no navegador: {url}")


def menu_porta(d, p):
    """Menu numerado de uma porta (versão simples)."""
    ip, porta = d["ip"], p["porta"]
    esq = "https" if chave(p) == "https" or porta in (443, 8443) else "http"
    while True:
        con.rule(f"[bold {RED}]{ip}:{porta}[/]  {p['servico']}  {p['produto']}")
        if porta in DICAS:
            con.print(f"💡 {DICAS[porta]}")
        op = [("1", "Versão detalhada + scripts padrão (nmap -sV -sC)"),
              ("2", "Banner bruto (o que o serviço fala ao conectar)"),
              ("3", f"Scripts do serviço ({SCRIPTS.get(chave(p), 'banner')})")]
        if eh_web(p):
            op += [("4", "Cabeçalhos HTTP (curl -I)"), ("5", "Tecnologias do site (whatweb)"),
                   ("6", "Abrir no navegador do Windows"), ("7", "Varredura web nikto (barulhenta, ~5 min)")]
        if chave(p) == "https" or porta in (443, 8443):
            op += [("8", "Certificado TLS (openssl)")]
        op += [("9", "Conectar na mão (nc)"), ("v", "voltar")]
        for k, t in op:
            con.print(f"  [bold]{k}[/bold]  {t}")
        c = ask()
        if c in ("v", "b", "q", ""):
            return
        if c == "1":
            con.print(run(["nmap", "-sT", "-sV", "-sC", "-Pn", "-n", "-p", str(porta), ip], 300))
        elif c == "2":
            con.print(Panel(banner(ip, porta), title="banner"))
        elif c == "3":
            con.print(run(["nmap", "-sT", "-Pn", "-n", "-sV", "-p", str(porta), "--script",
                           SCRIPTS.get(chave(p), "banner"), ip], 300))
        elif c == "4" and eh_web(p):
            con.print(run(["curl", "-skI", "--max-time", "8", f"{esq}://{ip}:{porta}/"], 15))
        elif c == "5" and eh_web(p):
            con.print(run(["whatweb", "-a", "1", "--color=never", f"{esq}://{ip}:{porta}/"], 60))
        elif c == "6" and eh_web(p):
            abrir_windows(f"{esq}://{ip}:{porta}/")
        elif c == "7" and eh_web(p):
            if ask("nikto faz MUITAS requisições. Confirma? \\[s/N]") == "s":
                live(["nikto", "-h", f"{esq}://{ip}:{porta}/", "-maxtime", "300s"])
        elif c == "8":
            con.print(run(["sh", "-c", f"echo | openssl s_client -connect {ip}:{porta} -servername {ip} "
                           f"2>/dev/null | openssl x509 -noout -subject -issuer -dates -ext subjectAltName"], 15))
        elif c == "9":
            live(["nc", "-v", ip, str(porta)])
        else:
            continue
        pause()

# ---------------------------------------------------------------- aparelho
# WSL em modo mirrored: pacote cru (nmap -sS, -sU, -O) não volta. Por isso
# tudo aqui usa -sT (connect) e o palpite de SO vem do TTL + banners.

def palpite_so(d):
    """Palpite de sistema pelo TTL do ping (64 Linux/celular, 128 Windows, 255 rede) e pelos serviços."""
    out = run(["ping", "-c", "3", "-W", "1", d["ip"]], 10)
    ttl = re.findall(r"ttl=(\d+)", out)
    if ttl:
        t = int(ttl[0])
        so = ("Linux / Android / iPhone / IoT" if t <= 64 else
              "Windows" if t <= 128 else "Roteador / switch / equipamento de rede")
        con.print(f"🧭 TTL {t} → provável [bold]{so}[/bold]")
    else:
        con.print("🧭 Não respondeu ping (firewall?) — sem palpite pelo TTL")
    o = spin("Lendo banners dos serviços...", run,
             ["nmap", "-sT", "-sV", "-Pn", "-n", "--top-ports", "100", d["ip"]], 300)
    linhas = [l for l in o.splitlines() if re.search(r"Service Info|OS:|open", l)]
    con.print("\n".join(linhas) or "(nenhum serviço deu pista)")


def menu_aparelho(d, n):
    """Menu numerado de um aparelho (versão simples)."""
    while True:
        con.clear()
        info = Table.grid(padding=(0, 2))
        info.add_column(style="dim", justify="right")
        info.add_column(style="bold")
        info.add_row("IP", d["ip"] + ("  (gateway)" if d["ip"] == n["gw"] else ""))
        info.add_row("MAC", d["mac"])
        info.add_row("Fabricante", d["vendor"] or "?")
        info.add_row("Tipo", d.get("tipo") or "?")
        info.add_row("Nome", d["nome"] or "?")
        con.print(Panel(info, title=f"[bold {RED}]Aparelho[/]", border_style=RED, box=box.ROUNDED))
        if d["portas"]:
            t = Table(box=box.SIMPLE, header_style=f"bold {RED}")
            for c in ("#", "Porta", "Serviço", "Produto/versão", "O que é"):
                t.add_column(c)
            for i, p in enumerate(d["portas"], 1):
                t.add_row(str(i), f"{p['porta']}/{p['proto']}", p["servico"], p["produto"][:40],
                          DICAS.get(p["porta"], "")[:40])
            con.print(t)
            con.print("[dim]Digite p1, p2... pra abrir uma porta[/dim]")
        elif d["portas"] == []:
            con.print("🔒 Nenhuma porta aberta encontrada nessa varredura.")
        op = [("1", "Portas abertas (top 1000, rápido)"), ("2", "Portas abertas (TODAS 1–65535)"),
              ("3", "Palpite de sistema (TTL + serviços)"), ("4", "Ping (5 pacotes)"),
              ("5", "Traceroute"), ("6", "Nomes: DNS reverso + NetBIOS + mDNS"),
              ("7", "Abrir http:// no navegador do Windows"),
              ("8", "Vulnerabilidades conhecidas (nmap --script vuln, barulhento)"),
              ("s", "Salvar relatório deste aparelho"), ("v", "voltar pra lista")]
        for k, t in op:
            con.print(f"  [bold]{k}[/bold]  {t}")
        c = ask()
        if c in ("v", "b", "q", ""):
            return
        m = re.match(r"^p?(\d+)$", c)
        if c.startswith("p") and m and d["portas"] and 1 <= int(m.group(1)) <= len(d["portas"]):
            menu_porta(d, d["portas"][int(m.group(1)) - 1])
            continue
        if c == "1":
            scan_portas(d)
            continue
        if c == "2":
            scan_portas(d, todas=True)
            continue
        if c == "3":
            palpite_so(d)
        elif c == "4":
            live(["ping", "-c", "5", d["ip"]])
        elif c == "5":
            live(["traceroute", "-n", "-w", "1", d["ip"]])
        elif c == "6":
            con.print(run(["dig", "+short", "-x", d["ip"], f"@{n['gw']}"], 8))
            con.print(run(["nbtscan", "-v", d["ip"]], 15))
            con.print("mDNS: " + (mdns_nome(d["ip"]) or "(nada)"))
            con.print(run(["getent", "hosts", d["ip"]], 5) or "(getent: nada)")
        elif c == "7":
            abrir_windows(f"http://{d['ip']}/")
        elif c == "8":
            if ask("Isso manda muitos testes pro aparelho. Confirma? \\[s/N]") == "s":
                con.print(spin("Rodando scripts vuln...", run,
                               ["nmap", "-sT", "-sV", "--script", "vuln", "-Pn", "-n", d["ip"]], 1200))
        elif c == "s":
            save_report(d["ip"])
        else:
            continue
        pause()

# ---------------------------------------------------------------- rede nova

def rede_autorizada(n):
    """Na primeira vez em cada rede, pergunta se ela é sua ou autorizada. A resposta "sim" fica em ~/.lanscan-redes."""
    h, uid, gid = home_dir()
    f = os.path.join(h, ".lanscan-redes")
    chave_rede = f"{n['gwmac']} {n['net']}"
    try:
        if chave_rede in open(f).read():
            return True
    except OSError:
        pass
    con.print(f"⚠️  Rede nova: [bold]{n['wifi'].get('ssid', n['net'])}[/bold]  (gateway {n['gw']} {n['gwmac']})")
    con.print("   Varredura só em rede sua ou com autorização por escrito do dono.")
    if ask("Essa rede é sua/autorizada? \\[s/N]") != "s":
        return False
    with open(f, "a") as fh:
        fh.write(f"{chave_rede}  # {n['wifi'].get('ssid', '')} {dt.date.today()}\n")
    os.chown(f, uid, gid)
    return True

# ---------------------------------------------------------------- principal

AJUDA = """[bold]Atalhos da lista[/bold]
  1..N   abre o aparelho          a   portas (top 100) de TODOS
  r      varre a rede de novo      s   salva relatório
  i      atualiza info da rede      q   sair
[bold]Dentro do aparelho[/bold]: 1 portas · p1/p2… abre a porta · v volta"""


def main():
    """Entrada da versão simples (lanscan --simples): lê os argumentos, pede autorização e abre a lista."""
    a = sys.argv[1:]
    if a and a[0] in ("-h", "--help"):
        con.print(__doc__)
        con.print(AJUDA)
        return
    if os.geteuid() != 0:
        con.print("Precisa de root (arp-scan). Rode: [bold]sudo lanscan[/bold]")
        return
    n = spin("Lendo a rede...", coletar_rede)
    if a and a[0] == "-i":
        con.print(painel_rede(n))
        return
    if not rede_autorizada(n):
        con.print(painel_rede(n))
        con.print("Ok, só mostrei as informações. Nada foi varrido.")
        return
    devs = descobrir(n)
    if a and re.match(r"^\d+\.\d+\.\d+\.\d+$", a[0]):
        alvo = next((d for d in devs if d["ip"] == a[0]), None)
        if alvo is None:
            alvo = dict(ip=a[0], mac="?", vendor="", nome="", portas=None)
        menu_aparelho(alvo, n)
    while True:
        con.clear()
        con.print(painel_rede(n))
        con.print(tabela(devs, n))
        con.print(f"[dim]{len(devs)} aparelhos · 1..{len(devs)} abre · a portas de todos · "
                  f"r re-varrer · i info · s salvar · h ajuda · q sair[/dim]")
        c = ask()
        if c == "q":
            break
        if c.isdigit() and 1 <= int(c) <= len(devs):
            menu_aparelho(devs[int(c) - 1], n)
        elif c == "r":
            devs = descobrir(n)
        elif c == "i":
            n = spin("Lendo a rede...", coletar_rede)
        elif c == "a":
            scan_todos(devs)
        elif c == "s":
            save_report("rede")
            pause()
        elif c == "h":
            con.print(AJUDA)
            pause()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        con.print("\ntchau 👋")
