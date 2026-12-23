#!/usr/bin/env python3
"""lanscan: tela navegável pelo teclado (Textual). Usa o lanscan.py como motor.

Setas navegam · Enter abre · Ctrl+T ações · Esc volta · q sai
Use SOMENTE em rede sua ou com autorização por escrito.
"""
import datetime as dt
import io
import os
import re
import shlex
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lanscan as L  # backend (funções de coleta da v1)
from rich.console import Console

_CON0, _SPIN0 = L.con, L.spin
# backend calado: nada de imprimir direto no terminal
L.con = Console(file=io.StringIO(), width=140)
L.spin = lambda msg, fn, *a, **k: fn(*a, **k)

from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen, Screen
from textual.widgets import DataTable, Footer, Input, Label, OptionList, RichLog, Static
from textual.widgets.option_list import Option

RED = "#d6281e"

CSS = f"""
Screen {{ background: #0b0b0c; }}
#topo {{ height: auto; }}
DataTable {{ height: 1fr; }}
DataTable > .datatable--cursor {{ background: {RED} 60%; }}
DataTable > .datatable--header {{ color: {RED}; text-style: bold; }}
#status {{ height: 1; color: $text-muted; padding: 0 1; }}
RichLog {{ height: 1fr; border: round #3a3a3e; padding: 0 1; }}
#portas {{ height: 45%; border: round #3a3a3e; }}
#infoap {{ height: auto; }}
ModalScreen {{ align: center middle; background: black 60%; }}
#menu {{ width: 70; height: auto; max-height: 80%; border: thick {RED}; background: #141416; }}
#menu Label {{ padding: 0 1; color: {RED}; text-style: bold; }}
#menu OptionList {{ height: auto; max-height: 30; border: none; }}
#menu Input {{ margin: 0 1 1 1; }}
"""

# ------------------------------------------------------------------ execução

def stream(app, log, cmd, timeout=900):
    """Roda o comando e joga cada linha no log, ao vivo."""
    app.call_from_thread(log.write, Text(f"$ {' '.join(cmd)}", style="dim"))
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             stdin=subprocess.DEVNULL, text=True, errors="replace")
    except FileNotFoundError:
        app.call_from_thread(log.write, f"(comando não encontrado: {cmd[0]})")
        return ""
    buf = []
    for ln in p.stdout:
        buf.append(ln)
        app.call_from_thread(log.write, Text(ln.rstrip("\n")))
    try:
        p.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
    app.call_from_thread(log.write, Text("── fim ──", style="dim"))
    return "".join(buf)


def note(app, log, msg, style=""):
    """Escreve uma linha no log a partir de uma thread de trabalho."""
    app.call_from_thread(log.write, Text(msg, style=style))

# ------------------------------------------------------------------ modais

class Menu(ModalScreen):
    """Menu de ações (Ctrl+T). Devolve a chave da opção."""
    BINDINGS = [Binding("escape", "dismiss(None)", "Fechar")]

    def __init__(self, titulo, opcoes):
        super().__init__()
        self.titulo, self.opcoes = titulo, opcoes

    def compose(self):
        with Vertical(id="menu"):
            yield Label(self.titulo)
            yield OptionList(*[Option(t, id=k) for k, t in self.opcoes])

    def on_option_list_option_selected(self, ev):
        """Fecha a janela devolvendo a opção escolhida."""
        self.dismiss(ev.option.id)


class Pergunta(ModalScreen):
    """Janela com um campo de texto. Devolve o texto ou None."""
    BINDINGS = [Binding("escape", "dismiss(None)", "Cancelar")]

    def __init__(self, titulo, valor=""):
        super().__init__()
        self.titulo, self.valor = titulo, valor

    def compose(self):
        with Vertical(id="menu"):
            yield Label(self.titulo)
            yield Input(value=self.valor)

    def on_input_submitted(self, ev):
        """Fecha a janela devolvendo o texto digitado."""
        self.dismiss(ev.value)


class SimNao(ModalScreen):
    """Janela de confirmação para ações barulhentas. Devolve True ou False."""
    BINDINGS = [Binding("escape", "dismiss(False)", "Não")]

    def __init__(self, titulo):
        super().__init__()
        self.titulo = titulo

    def compose(self):
        with Vertical(id="menu"):
            yield Label(self.titulo)
            yield OptionList(Option("✅ Sim", id="s"), Option("❌ Não", id="n"))

    def on_option_list_option_selected(self, ev):
        """Fecha a janela devolvendo a opção escolhida."""
        self.dismiss(ev.option.id == "s")

# ------------------------------------------------------------------ base com log

class ComLog(Screen):
    """Tela com RichLog + comando livre + salvar."""
    log_id = "log"

    def log_w(self):
        """O painel de log desta tela."""
        return self.query_one(f"#{self.log_id}", RichLog)

    def comando_livre(self, ip, porta=None):
        """Abre a caixa de comando com uma sugestão pronta de nmap e roda o que for confirmado."""
        sug = f"nmap -sT -Pn -n -sV {'-p ' + str(porta) + ' ' if porta else ''}{ip}"
        def feito(v):
            if v:
                self.rodar(shlex.split(v))
        self.app.push_screen(Pergunta("Comando livre (roda aqui, saída no log):", sug), feito)

    @work(thread=True)
    def rodar(self, cmd, timeout=900):
        """Roda um comando em segundo plano, com a saída ao vivo no log."""
        stream(self.app, self.log_w(), cmd, timeout)

    def suspenso(self, cmd):
        """Comando interativo (nc): solta o terminal e volta depois."""
        with self.app.suspend():
            print(f"$ {' '.join(cmd)}   (Ctrl+C volta pro lanscan)")
            try:
                subprocess.call(cmd)
            except KeyboardInterrupt:
                pass
        self.log_w().write(Text(f"$ {' '.join(cmd)} (sessão interativa encerrada)", style="dim"))

    def salvar(self, nome):
        """Grava o conteúdo da tela em ~/lanscan/, com o dono certo (não root)."""
        h, uid, gid = L.home_dir()
        d = os.path.join(h, "lanscan")
        os.makedirs(d, exist_ok=True)
        f = os.path.join(d, f"{dt.datetime.now():%Y%m%d-%H%M%S}-{nome}.txt")
        linhas = [str(getattr(s, "text", s)) for s in self.log_w().lines]
        with open(f, "w") as fh:
            fh.write("\n".join(linhas))
        os.chown(d, uid, gid)
        os.chown(f, uid, gid)
        self.notify(f"Salvo: {f}")

# ------------------------------------------------------------------ porta

class TelaPorta(ComLog):
    """Uma porta: ações do serviço que está nela."""
    BINDINGS = [Binding("escape", "app.pop_screen", "Voltar"),
                Binding("ctrl+t", "acoes", "Ações", priority=True),
                Binding("enter", "acoes", "Ações", show=False),
                Binding("s", "salvar", "Salvar"),
                Binding("c", "livre", "Comando livre")]

    def __init__(self, d, p):
        super().__init__()
        self.d, self.p = d, p
        self.esq = "https" if L.chave(p) == "https" or p["porta"] in (443, 8443) else "http"

    def compose(self):
        p = self.p
        t = Text()
        t.append(f" {self.d['ip']}:{p['porta']}/{p['proto']} ", style=f"bold white on {RED}")
        t.append(f"  {p['servico']}  {p['produto']}\n", style="bold")
        if p["porta"] in L.DICAS:
            t.append(f" 💡 {L.DICAS[p['porta']]}\n")
        t.append(" Ctrl+T (ou Enter) abre as ações desta porta", style="dim")
        yield Static(t, id="infoap")
        yield RichLog(id="log", wrap=True, markup=False)
        yield Footer()

    def opcoes(self):
        """Ações que fazem sentido para esta porta (as de site só aparecem em porta web)."""
        p = self.p
        op = [("sv", "🔎 Versão detalhada + scripts padrão (nmap -sV -sC)"),
              ("ban", "📜 Banner bruto (o que o serviço fala ao conectar)"),
              ("scr", f"🧩 Scripts do serviço ({L.SCRIPTS.get(L.chave(p), 'banner')})")]
        if L.eh_web(p):
            op += [("hdr", "🌐 Cabeçalhos HTTP (curl -I)"), ("ww", "🧪 Tecnologias do site (whatweb)"),
                   ("nav", "🖥️ Abrir no navegador do Windows"),
                   ("nik", "💥 Varredura web nikto (barulhenta, até 5 min)")]
        if self.esq == "https":
            op += [("tls", "🔐 Certificado TLS (openssl)")]
        op += [("nc", "⌨️ Conectar na mão (nc)"), ("cmd", "✏️ Comando livre…"), ("sal", "💾 Salvar log")]
        return op

    def action_acoes(self):
        """Ctrl+T: abre o menu de ações."""
        self.app.push_screen(Menu(f"Ações · porta {self.p['porta']}", self.opcoes()), self.executar)

    def action_salvar(self):
        self.salvar(f"{self.d['ip']}-{self.p['porta']}")

    def action_livre(self):
        self.comando_livre(self.d["ip"], self.p["porta"])

    def on_mount(self):
        self.action_acoes()

    def executar(self, k):
        """Recebe a chave escolhida no menu e faz a ação."""
        ip, porta, p = self.d["ip"], str(self.p["porta"]), self.p
        url = f"{self.esq}://{ip}:{porta}/"
        if k == "sv":
            self.rodar(["nmap", "-sT", "-sV", "-sC", "-Pn", "-n", "-p", porta, ip])
        elif k == "ban":
            self.log_w().write(Text(L.banner(ip, p["porta"])))
        elif k == "scr":
            self.rodar(["nmap", "-sT", "-sV", "-Pn", "-n", "-p", porta, "--script",
                        L.SCRIPTS.get(L.chave(p), "banner"), ip])
        elif k == "hdr":
            self.rodar(["curl", "-skI", "--max-time", "8", url])
        elif k == "ww":
            self.rodar(["whatweb", "-a", "1", "--color=never", url])
        elif k == "nav":
            L.abrir_windows(url)
            self.notify("Abri no navegador do Windows")
        elif k == "nik":
            def ok(sim):
                if sim:
                    self.rodar(["nikto", "-h", url, "-maxtime", "300s"], 400)
            self.app.push_screen(SimNao("nikto faz MUITAS requisições. Confirma?"), ok)
        elif k == "tls":
            self.rodar(["sh", "-c", f"echo | openssl s_client -connect {ip}:{porta} -servername {ip} 2>/dev/null"
                        " | openssl x509 -noout -subject -issuer -dates -ext subjectAltName"])
        elif k == "nc":
            self.suspenso(["nc", "-v", ip, porta])
        elif k == "cmd":
            self.action_livre()
        elif k == "sal":
            self.action_salvar()

# ------------------------------------------------------------------ aparelho

class TelaAparelho(ComLog):
    """Um aparelho: suas portas abertas e o log dos comandos."""
    BINDINGS = [Binding("escape", "app.pop_screen", "Voltar"),
                Binding("ctrl+t", "acoes", "Ações", priority=True),
                Binding("p", "portas", "Portas"),
                Binding("s", "salvar", "Salvar"),
                Binding("c", "livre", "Comando livre")]

    def __init__(self, d, n):
        super().__init__()
        self.d, self.n = d, n

    def compose(self):
        d = self.d
        t = Text()
        t.append(f" {d['ip']} ", style=f"bold white on {RED}")
        if d["ip"] == self.n["gw"]:
            t.append(" gateway", style="yellow")
        t.append(f"   MAC {d['mac']}   {d['vendor'] or '?'}   {d.get('tipo', '')}   {d['nome']}\n", style="bold")
        t.append(" ↑↓ escolhe a porta · Enter abre a porta · Ctrl+T ações do aparelho · p procura portas",
                 style="dim")
        yield Static(t, id="infoap")
        tb = DataTable(id="portas", cursor_type="row", zebra_stripes=True)
        yield tb
        yield RichLog(id="log", wrap=True, markup=False)
        yield Footer()

    def on_mount(self):
        tb = self.query_one("#portas", DataTable)
        tb.add_columns("Porta", "Serviço", "Produto/versão", "O que é")
        self.encher()
        if self.d["portas"] is None:
            self.action_portas()
        tb.focus()

    def encher(self):
        """Redesenha a tabela com os dados atuais."""
        tb = self.query_one("#portas", DataTable)
        tb.clear()
        for p in self.d["portas"] or []:
            tb.add_row(f"{p['porta']}/{p['proto']}", p["servico"], p["produto"][:45],
                       L.DICAS.get(p["porta"], ""), key=str(p["porta"]))
        if self.d["portas"] == []:
            self.log_w().write("🔒 Nenhuma porta aberta encontrada.")

    def on_data_table_row_selected(self, ev):
        porta = int(ev.row_key.value)
        p = next(x for x in self.d["portas"] if x["porta"] == porta)
        self.app.push_screen(TelaPorta(self.d, p))

    @work(thread=True, exclusive=True, group="portas")
    def scan(self, todas=False):
        """Varre as portas em segundo plano e atualiza a tabela."""
        log = self.log_w()
        note(self.app, log, f"⏳ Procurando portas abertas ({'todas 65535 — demora' if todas else 'top 1000'})…",
             "bold")
        note(self.app, log, f"$ nmap -sT -sV --version-light --open -T4 -n -Pn "
                            f"{'-p-' if todas else '--top-ports 1000'} {self.d['ip']}", "dim")
        L.scan_portas(self.d, todas)
        self.app.call_from_thread(self.encher)
        note(self.app, log, f"✅ {len(self.d['portas'])} portas abertas", "green")

    def action_portas(self):
        self.scan(False)

    def action_salvar(self):
        self.salvar(self.d["ip"])

    def action_livre(self):
        self.comando_livre(self.d["ip"])

    def action_acoes(self):
        """Ctrl+T: abre o menu de ações."""
        op = [("p1", "🔎 Portas abertas (top 1000, rápido)"),
              ("p2", "🔎 Portas abertas (TODAS 1–65535)"),
              ("so", "🧭 Palpite de sistema (TTL + serviços)"),
              ("ping", "📶 Ping (5 pacotes)"), ("tr", "🛣️ Traceroute"),
              ("nm", "🏷️ Nomes: DNS reverso + NetBIOS"),
              ("nav", "🖥️ Abrir http:// no navegador do Windows"),
              ("vul", "⚠️ Vulnerabilidades conhecidas (nmap vuln, barulhento)"),
              ("cmd", "✏️ Comando livre…"), ("sal", "💾 Salvar log")]
        self.app.push_screen(Menu(f"Ações · {self.d['ip']}", op), self.executar)

    def executar(self, k):
        """Recebe a chave escolhida no menu e faz a ação."""
        ip = self.d["ip"]
        if k == "p1":
            self.scan(False)
        elif k == "p2":
            self.scan(True)
        elif k == "so":
            self.palpite()
        elif k == "ping":
            self.rodar(["ping", "-c", "5", ip], 30)
        elif k == "tr":
            self.rodar(["traceroute", "-n", "-w", "1", ip], 120)
        elif k == "nm":
            self.rodar(["sh", "-c", f"dig +short -x {ip} @{self.n['gw']}; nbtscan -v {ip}; getent hosts {ip}"], 30)
        elif k == "nav":
            L.abrir_windows(f"http://{ip}/")
            self.notify("Abri no navegador do Windows")
        elif k == "vul":
            def ok(sim):
                if sim:
                    self.rodar(["nmap", "-sT", "-sV", "--script", "vuln", "-Pn", "-n", ip], 1500)
            self.app.push_screen(SimNao("Isso manda muitos testes pro aparelho. Confirma?"), ok)
        elif k == "cmd":
            self.action_livre()
        elif k == "sal":
            self.action_salvar()

    @work(thread=True)
    def palpite(self):
        """Palpite de sistema pelo TTL e pelos serviços."""
        log, ip = self.log_w(), self.d["ip"]
        out = stream(self.app, log, ["ping", "-c", "3", "-W", "1", ip], 15)
        ttl = re.findall(r"ttl=(\d+)", out)
        if ttl:
            t = int(ttl[0])
            so = ("Linux / Android / iPhone / IoT" if t <= 64 else
                  "Windows" if t <= 128 else "Roteador / switch / equipamento de rede")
            note(self.app, log, f"🧭 TTL {t} → provável {so}", "bold green")
        else:
            note(self.app, log, "🧭 Não respondeu ping (firewall?), sem palpite pelo TTL", "yellow")
        stream(self.app, log, ["nmap", "-sT", "-sV", "-Pn", "-n", "--top-ports", "100", ip], 400)

# ------------------------------------------------------------------ principal

class TelaRede(Screen):
    """Tela inicial: painel da rede e lista de aparelhos."""
    BINDINGS = [Binding("ctrl+t", "acoes", "Ações", priority=True),
                Binding("r", "varrer", "Re-varrer"),
                Binding("a", "todos", "Portas de todos"),
                Binding("i", "info", "Atualizar info"),
                Binding("q", "app.quit", "Sair")]

    def __init__(self, n):
        super().__init__()
        self.n = n
        self.devs = []

    def compose(self):
        yield Static(L.painel_rede(self.n), id="topo")
        yield DataTable(id="lista", cursor_type="row", zebra_stripes=True)
        yield Static("", id="status")
        yield Footer()

    def on_mount(self):
        tb = self.query_one("#lista", DataTable)
        tb.add_columns("IP", "MAC", "Fabricante", "Tipo", "Nome", "Portas abertas")
        tb.focus()
        self.action_varrer()

    def status(self, msg):
        """Troca o texto da linha de status."""
        self.query_one("#status", Static).update(msg)

    def encher(self):
        """Redesenha a tabela com os dados atuais."""
        tb = self.query_one("#lista", DataTable)
        linha = tb.cursor_row
        tb.clear()
        for d in self.devs:
            ip = Text(d["ip"])
            if d.get("eu"):
                ip.append(" (você)", style="cyan")
            elif d["ip"] == self.n["gw"]:
                ip.append(" (gateway)", style="yellow")
            portas = "—" if d["portas"] is None else (
                ", ".join(str(p["porta"]) for p in d["portas"][:10]) or "nenhuma")
            tb.add_row(ip, d["mac"], d["vendor"][:32], d.get("tipo", ""), d["nome"][:28], portas, key=d["ip"])
        if linha and linha < len(self.devs):
            tb.move_cursor(row=linha)
        self.status(f" {len(self.devs)} aparelhos · ↑↓ navega · Enter abre · Ctrl+T ações · a portas de todos")

    @work(thread=True, exclusive=True, group="rede")
    def action_varrer(self):
        """Tecla r: varre a rede de novo."""
        self.app.call_from_thread(self.status, " ⏳ Varrendo a rede (arp-scan + nomes)…")
        self.devs = L.descobrir(self.n)
        self.app.call_from_thread(self.encher)

    @work(thread=True, exclusive=True, group="rede")
    def action_todos(self):
        """Tecla a: portas mais comuns de todos os aparelhos."""
        self.app.call_from_thread(self.status, " ⏳ Portas top 100 em todos os aparelhos…")
        L.scan_todos(self.devs)
        self.app.call_from_thread(self.encher)

    @work(thread=True, exclusive=True, group="info")
    def action_info(self):
        """Tecla i: atualiza o painel da rede."""
        self.n = L.coletar_rede()
        self.app.call_from_thread(self.query_one("#topo", Static).update, L.painel_rede(self.n))

    def atual(self):
        """Aparelho selecionado na tabela, ou None."""
        tb = self.query_one("#lista", DataTable)
        if not self.devs or tb.cursor_row is None:
            return None
        return self.devs[tb.cursor_row]

    def on_data_table_row_selected(self, ev):
        d = next(x for x in self.devs if x["ip"] == ev.row_key.value)
        self.app.push_screen(TelaAparelho(d, self.n))

    def action_acoes(self):
        """Ctrl+T: abre o menu de ações."""
        d = self.atual()
        op = [("abrir", f"📂 Abrir {d['ip'] if d else 'aparelho'}"),
              ("todos", "🔎 Portas (top 100) de TODOS os aparelhos"),
              ("varrer", "🔄 Varrer a rede de novo"),
              ("info", "🛰️ Atualizar info da rede"),
              ("sal", "💾 Salvar relatório da rede"),
              ("sair", "🚪 Sair")]
        self.app.push_screen(Menu("Ações · rede", op), self.executar)

    def executar(self, k):
        """Recebe a chave escolhida no menu e faz a ação."""
        if k == "abrir" and self.atual():
            self.app.push_screen(TelaAparelho(self.atual(), self.n))
        elif k == "todos":
            self.action_todos()
        elif k == "varrer":
            self.action_varrer()
        elif k == "info":
            self.action_info()
        elif k == "sal":
            self.salvar()
        elif k == "sair":
            self.app.exit()

    def salvar(self):
        """Grava o conteúdo da tela em ~/lanscan/, com o dono certo (não root)."""
        c = Console(record=True, width=140, file=io.StringIO())
        c.print(L.painel_rede(self.n))
        c.print(L.tabela(self.devs, self.n))
        h, uid, gid = L.home_dir()
        d = os.path.join(h, "lanscan")
        os.makedirs(d, exist_ok=True)
        f = os.path.join(d, f"{dt.datetime.now():%Y%m%d-%H%M%S}-rede.txt")
        with open(f, "w") as fh:
            fh.write(c.export_text())
        os.chown(d, uid, gid)
        os.chown(f, uid, gid)
        self.notify(f"Salvo: {f}")


class Lanscan(App):
    """O aplicativo Textual."""
    CSS = CSS
    TITLE = "LANSCAN · Tristan"

    def __init__(self, n, alvo=None):
        super().__init__()
        self.n, self.alvo = n, alvo

    def on_mount(self):
        self.theme = "textual-dark"
        self.push_screen(TelaRede(self.n))
        if self.alvo:
            d = dict(ip=self.alvo, mac="?", vendor="", nome="", portas=None)
            self.push_screen(TelaAparelho(d, self.n))


def main():
    """Entrada do programa: argumentos, checagem de root, autorização da rede e abertura da tela."""
    a = sys.argv[1:]
    if a and a[0] in ("-h", "--help"):
        print(__doc__)
        print("  lanscan            tela navegável\n  lanscan <IP>       abre direto o aparelho\n"
              "  lanscan -i         só as informações da rede\n  lanscan --simples  versão antiga (menus numerados)")
        return
    if a and a[0] == "--simples":
        sys.argv = [sys.argv[0]] + a[1:]
        L.con, L.spin = _CON0, _SPIN0
        return L.main()
    if os.geteuid() != 0:
        print("Precisa de root (arp-scan). Rode: sudo lanscan")
        return
    c = Console()
    with c.status("[bold]Lendo a rede...[/bold]"):
        n = L.coletar_rede()
    if a and a[0] == "-i":
        c.print(L.painel_rede(n))
        return
    L.con = c  # pergunta da rede nova usa o console normal
    ok = L.rede_autorizada(n)
    L.con = Console(file=io.StringIO(), width=140)
    if not ok:
        c.print(L.painel_rede(n))
        c.print("Ok, só mostrei as informações. Nada foi varrido.")
        return
    alvo = a[0] if a and re.match(r"^\d+\.\d+\.\d+\.\d+$", a[0]) else None
    Lanscan(n, alvo).run()


if __name__ == "__main__":
    main()
