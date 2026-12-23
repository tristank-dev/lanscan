# Como funciona

## Os dois arquivos

| Arquivo | Papel |
|---|---|
| `lanscan.py` | Motor: coleta os dados e roda os comandos. Também tem a versão simples, com menus numerados. |
| `lanscan_tui.py` | Tela navegável, feita com [Textual](https://textual.textualize.io/). Importa o motor como `L`. |

A tela não sabe varrer rede, e o motor não sabe desenhar janela. Para usar o motor em outro projeto, basta importar `lanscan.py`.

## O caminho de uma varredura

1. **`main()`** confere se é root. O `arp-scan` precisa disso.
2. **`coletar_rede()`** descobre interface, gateway, DNS, Wi-Fi e IP público.
3. **`rede_autorizada()`** pergunta, uma vez por rede, se você pode varrer. A rede é reconhecida pelo MAC do gateway mais a faixa de IP.
4. **`descobrir()`** acha os aparelhos:
   - `arp-scan` pergunta "quem tem este IP?" para a faixa inteira;
   - a tabela ARP do Linux completa com quem ele já conhecia;
   - o começo do MAC dá o fabricante;
   - DNS reverso, NetBIOS e mDNS dão o nome;
   - **`classificar()`** dá o palpite do tipo.
5. **`scan_portas()`** roda o nmap quando você abre um aparelho.
6. **`TelaPorta`** oferece as ações do serviço que está na porta.

## Os dados

Cada aparelho é um dicionário:

```python
{"ip": "192.168.1.20", "mac": "aa:bb:cc:00:00:20", "vendor": "Fabricante", "nome": "sala",
 "mdns": "sala.local", "tipo": "📺 Chromecast/Android TV", "portas": None}
```

`portas` vale `None` quando ainda não foi varrido, `[]` quando não achou nada e uma lista quando achou:

```python
{"porta": 443, "proto": "tcp", "servico": "http", "produto": "nginx 1.24", "tunnel": "ssl"}
```

## Decisões

### Por que só `-sT`
O WSL em modo de rede espelhada não devolve as respostas de pacotes crus. Varredura SYN (`-sS`), UDP (`-sU`) e detecção de sistema (`-O`) voltam vazias. O `-sT` completa a conexão TCP e funciona em qualquer ambiente. Em Kali nativo dá para trocar por `-sS`.

### Por que o tipo do aparelho é um palpite
Celular moderno usa **MAC aleatório**, e o fabricante some. Sobram outras pistas, testadas da mais forte para a mais fraca:

| Pista | Indica |
|---|---|
| Porta 62078 aberta | iPhone ou iPad |
| Porta 5555 aberta | Android com depuração (ADB) exposta: vale investigar |
| Porta 8009 aberta | Chromecast ou Android TV |
| Porta 7000 aberta | Aparelho Apple (AirPlay) |
| Nome mDNS | "iphone", "galaxy", "macbook"... |
| MAC aleatório, sem mais nada | Provável celular |

### Por que perguntar DNS e Wi-Fi ao Windows
Dentro do WSL, o Linux vê um DNS intermediário e uma placa virtual. Os dados reais vêm do `ipconfig.exe` e do `netsh.exe`. Fora do WSL essas funções devolvem vazio e o programa segue.

### Threads
Rede é espera. As consultas rodam em paralelo com `ThreadPoolExecutor`. Na tela, `@work(thread=True)` evita que ela congele, e `call_from_thread` leva o resultado de volta com segurança.

## Ações barulhentas e o catálogo de risco

Toda ação tem um risco:

| Risco | Cor | Comportamento |
|---|---|---|
| 1 — passivo | 🟢 | só lê e sai (banner, cabeçalhos, certificado, `nmap -sV`): roda direto. |
| 2 — ativo | 🟡 | autentica, tenta credencial, pede uma requisição especial: pede confirmação. |
| 3 — barulhento | 🔴 | muitos pacotes, aparece nos registros e pode travar aparelho frágil (flood, `nikto`, `hydra`, `nmap --script vuln`): exige confirmação explícita. |

O catálogo fica em `acoes.py`, separado do motor. Cada item diz o serviço a que serve, o risco, os pacotes que precisa e o comando. Ao acrescentar uma ferramenta, o programa avisa se ela falta antes de rodar.

O contexto da ação leva o caminho de `listas/` (amostras de usuário, senha e combos para o `hydra`). Para uso sério, troque por listas maiores.

## `--dry-run` e escopo

`--dry-run` liga a constante `SECO`: o comando continua aparecendo no log, mas `run()` devolve um marcador e nada é executado. Serve para estudar e para testar o catálogo numa rede alheia.

`~/.lanscan-excluir` (um CIDR por linha) marca aparelhos como fora de escopo: aparecem esmaecidos e ficam fora das varreduras em lote.

## Ideias para contribuir

- Usar `-sS`, UDP e `-O` quando estiver em Linux nativo.
- Comparar duas varreduras e mostrar o que mudou.
- Exportar em CSV ou JSON.
- Suporte a IPv6.
- Traduzir para inglês.
