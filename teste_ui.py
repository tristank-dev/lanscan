import asyncio
import sys

sys.path.insert(0, "/home/kelvin/work/lanscan")
import lanscan as L
import lanscan_tui as T
from textual.widgets import OptionList, RichLog

L.SECO = True  # nada executa de verdade; só imprime os comandos


async def main():
    dev = dict(ip="10.9.9.9", mac="aa:bb", vendor="teste", nome="x", tipo="servidor",
               portas=[dict(porta=22, proto="tcp", servico="ssh", produto="OpenSSH")])
    n = dict(iface="eth0", dev="eth0", ip="10.9.9.8", net="10.9.9.0/24", gw="10.9.9.1",
             gwmac="cc:dd", mac="ee:ff", mtu=1500, prefix=24, mask="255.255.255.0",
             hosts=254, dns_win=["10.9.9.1"], dns_wsl=[], pub="203.0.113.7",
             bcast="10.9.9.255", v6=[], outras=[], host="kali-teste", wifi={"ssid": "lab"},
             ssid="lab")
    app = T.Lanscan(n)  # classe app do arquivo
    async with app.run_test(size=(140, 40)) as pilot:
        app.push_screen(T.TelaAparelho(dev, n))
        await pilot.pause(0.4)
        await pilot.press("ctrl+t")       # abre menu de ações
        await pilot.pause(0.4)
        ol = app.screen.query_one(OptionList)
        idx = [o.id for o in ol.options].index("cal")
        ol.highlighted = idx            # vai direto em "cal"
        await pilot.pause(0.1)
        await pilot.press("enter")
        await pilot.pause(0.5)
        cat = [s for s in app.screen_stack if isinstance(s, T.Menu)]
        assert cat, "catálogo não abriu"
        assert "Ações indexadas" in cat[-1].titulo, cat[-1].titulo
        await pilot.press("enter")      # primeira ação (banner, passivo, dry-run)
        await pilot.pause(0.8)
        print("pilha:", [type(x).__name__ for x in app.screen_stack])
        log = [x for x in app.screen_stack if isinstance(x, T.ComLog)][-1].query_one(RichLog)
        txt = "\n".join(str(l.text) for l in log.lines)
        assert "ping -c 4 -W 1 10.9.9.9" in txt, txt[-400:]
        print("OK catalogo TUI:", cat[-1].titulo)
        print("OK comando no log:", [l.text for l in log.lines if "$ " in str(l.text)])
        # porta -> catálogo do serviço
        app.push_screen(T.TelaPorta(dev, dev["portas"][0]))
        await pilot.pause(0.4)
        await pilot.press("ctrl+t")
        await pilot.pause(0.4)
        m = [s for s in app.screen_stack if isinstance(s, T.Menu)][-1]
        ol2 = m.query_one(OptionList)
        ids = [o.id for o in ol2.options]
        assert "cat" in ids, ids
        ol2.highlighted = ids.index("cat")
        await pilot.press("enter")      # abre o catálogo do serviço
        await pilot.pause(0.5)
        cm = [s for s in app.screen_stack if isinstance(s, T.Menu)][-1]
        assert "indexadas" in cm.titulo, cm.titulo
        ol3 = cm.query_one(OptionList)
        ids3 = [o.id for o in ol3.options]
        assert "banner" in ids3, ids3
        ol3.highlighted = ids3.index("banner")
        await pilot.press("enter")      # banner (passivo; sem TTY cai no log)
        await pilot.pause(1.0)
        logp = [x for x in app.screen_stack if isinstance(x, T.ComLog)][-1].query_one(RichLog)
        txtp = "\n".join(str(l.text) for l in logp.lines)
        assert "nc -v 10.9.9.9 22" in txtp, txtp[-400:]
        print("OK catalogo do servico; itens:", ids3)


asyncio.run(main())
