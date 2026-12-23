# Referência das funções

Gerada a partir dos comentários do próprio código.

## `acoes.py`

O catálogo de ações indexadas (id, rótulo, risco, serviços, pacotes, nota, comando) e as funções `do_servico()`, `do_aparelho()`, `risco_de()` e `avaliar_portas()`. O comando recebe `(ip, porta, ctx)` nas ações de serviço e `(ip, ctx)` nas de aparelho.

## `lanscan.py`

| Função | O que faz |
|---|---|
| `run(cmd, timeout, show, enc)` | Roda e devolve a saída. Mostra o comando (pra estudar). |
| `live(cmd)` | Roda ligado no terminal (ping, traceroute, nc). Ctrl+C volta pro menu. |
| `spin(msg, fn)` | Mostra "msg" com um indicador girando enquanto fn(*a, **k) roda. Devolve o que fn devolver. |
| `ask(msg)` | Lê uma opção do teclado, sem espaços e em minúsculas. Ctrl+C ou Ctrl+D valem "q" (sair). |
| `pause()` | Espera um Enter, para dar tempo de ler o resultado antes de limpar a tela. |
| `home_dir()` | Pasta, uid e gid de quem chamou o sudo. Sem isto os relatórios iriam para /root e com dono root. |
| `save_report(nome)` | Grava em ~/lanscan/ tudo o que apareceu na tela (o Console é criado com record=True). |
| `default_iface()` | Interface e gateway da rota padrão de menor métrica. (None, None) se não houver rede. |
| `iface_info(dev)` | IP, máscara, rede, MAC, MTU e IPv6 global de uma interface, lidos de "ip -j addr". |
| `win_cmd(exe)` | Roda um .exe do Windows de dentro do WSL. Fora do WSL devolve "" e o resto do programa segue normal. |
| `win_dns(ip)` | DNS real do Windows (o resolv.conf do WSL aponta pro proxy 10.255.255.254). |
| `win_wifi()` | Dados do Wi-Fi (SSID, BSSID, sinal, canal, segurança) pelo netsh. Aceita Windows em português e em inglês. |
| `public_ip()` | IP público, operadora e cidade. ATENÇÃO: é a única função que consulta um serviço externo (ipinfo.io). |
| `other_ifaces(dev)` | Lista as outras interfaces com IPv4 (VPN, Docker etc.), para não confundir com a rede principal. |
| `mac_vendor(mac)` | Fabricante pelo início do MAC (OUI). Se o bit "administrado localmente" está ligado, o MAC é aleatório. |
| `coletar_rede()` | Junta tudo o que o painel do topo mostra. As consultas lentas rodam em paralelo. |
| `painel_rede(n)` | Monta o painel do topo (Rich) a partir do dicionário de coletar_rede(). |
| `nomes(ips, gw)` | DNS reverso de vários IPs ao mesmo tempo, perguntando direto ao gateway. Devolve {ip: nome}. |
| `netbios(net)` | Nomes de máquinas Windows/Samba pelo nbtscan. Devolve {ip: nome}. |
| `mdns_nome(ip)` | Pergunta o nome .local ao próprio aparelho (mDNS, porta 5353). Devolve "" se ele não responder. |
| `porta_aberta(ip, porta, t)` | True se a conexão TCP completa em até t segundos. |
| `sondar(d)` | Coleta as pistas de um aparelho: nome mDNS e quais das PORTAS_TIPO estão abertas. |
| `classificar(d, mdns, abertas)` | Palpite do tipo de aparelho. A ordem dos testes importa: da pista mais forte para a mais fraca. |
| `descobrir(n)` | Acha os aparelhos: arp-scan + tabela ARP do kernel, depois fabricante, nome e tipo. Lista ordenada por IP. |
| `tabela(devs, n)` | Monta a tabela de aparelhos da versão simples e do relatório salvo. |
| `nmap_xml(args, msg, timeout)` | Roda o nmap com saída XML e devolve a raiz da árvore, ou None se falhar. |
| `parse_portas(root, ip)` | Extrai do XML do nmap só as portas abertas de um IP: porta, protocolo, serviço, versão e túnel TLS. |
| `scan_portas(d, todas)` | Procura portas abertas em um aparelho (as 1000 mais comuns ou todas) e guarda em d["portas"]. |
| `scan_todos(devs)` | As 100 portas mais comuns em todos os aparelhos, em uma única execução do nmap. |
| `chave(p)` | Normaliza o nome do serviço do nmap para escolher os scripts certos (http, https, ssh...). |
| `eh_web(p)` | True se vale oferecer as ações de site (cabeçalhos, whatweb, navegador, nikto). |
| `banner(ip, porta)` | Conecta e lê 3 s. Se o serviço ficar calado, manda um HEAD HTTP para ver se ele responde. |
| `abrir_windows(url)` | Abre a URL no navegador do Windows (WSL). Fora do WSL só mostra o endereço. |
| `menu_porta(d, p)` | Menu numerado de uma porta (versão simples). |
| `palpite_so(d)` | Palpite de sistema pelo TTL do ping (64 Linux/celular, 128 Windows, 255 rede) e pelos serviços. |
| `menu_aparelho(d, n)` | Menu numerado de um aparelho (versão simples). |
| `rede_autorizada(n)` | Na primeira vez em cada rede, pergunta se ela é sua ou autorizada. A resposta "sim" fica em ~/.lanscan-redes. |
| `main()` | Entrada da versão simples (lanscan --simples): lê os argumentos, pede autorização e abre a lista. |

## `lanscan_tui.py`

| Função | O que faz |
|---|---|
| `stream(app, log, cmd, timeout)` | Roda o comando e joga cada linha no log, ao vivo. |
| `note(app, log, msg, style)` | Escreve uma linha no log a partir de uma thread de trabalho. |
| `main()` | Entrada do programa: argumentos, checagem de root, autorização da rede e abertura da tela. |

### Menu

Menu de ações (Ctrl+T). Devolve a chave da opção.

| Função | O que faz |
|---|---|
| `on_option_list_option_selected(ev)` | Fecha a janela devolvendo a opção escolhida. |

### Pergunta

Janela com um campo de texto. Devolve o texto ou None.

| Função | O que faz |
|---|---|
| `on_input_submitted(ev)` | Fecha a janela devolvendo o texto digitado. |

### SimNao

Janela de confirmação para ações barulhentas. Devolve True ou False.

| Função | O que faz |
|---|---|
| `on_option_list_option_selected(ev)` | Fecha a janela devolvendo a opção escolhida. |

### ComLog

Tela com RichLog + comando livre + salvar.

| Função | O que faz |
|---|---|
| `log_w()` | O painel de log desta tela. |
| `comando_livre(ip, porta)` | Abre a caixa de comando com uma sugestão pronta de nmap e roda o que for confirmado. |
| `rodar(cmd, timeout)` | Roda um comando em segundo plano, com a saída ao vivo no log. |
| `suspenso(cmd)` | Comando interativo (nc): solta o terminal e volta depois. |
| `salvar(nome)` | Grava o conteúdo da tela em ~/lanscan/, com o dono certo (não root). |

### TelaPorta

Uma porta: ações do serviço que está nela.

| Função | O que faz |
|---|---|
| `opcoes()` | Ações que fazem sentido para esta porta (as de site só aparecem em porta web). |
| `action_acoes()` | Ctrl+T: abre o menu de ações. |
| `executar(k)` | Recebe a chave escolhida no menu e faz a ação. |
| `catalogo(itens, porta)` | Abre o catálogo de ações indexadas com cor de risco. |

### TelaAparelho

Um aparelho: suas portas abertas e o log dos comandos.

| Função | O que faz |
|---|---|
| `encher()` | Redesenha a tabela com os dados atuais. |
| `scan(todas)` | Varre as portas em segundo plano e atualiza a tabela. |
| `action_acoes()` | Ctrl+T: abre o menu de ações. |
| `executar(k)` | Recebe a chave escolhida no menu e faz a ação. |
| `palpite()` | Palpite de sistema pelo TTL e pelos serviços. |
| `catalogo(itens, porta)` | Catálogo de ações do aparelho (hping3, flood, etc.). |

### TelaRede

Tela inicial: painel da rede e lista de aparelhos.

| Função | O que faz |
|---|---|
| `status(msg)` | Troca o texto da linha de status. |
| `encher()` | Redesenha a tabela com os dados atuais. |
| `action_varrer()` | Tecla r: varre a rede de novo. |
| `action_todos()` | Tecla a: portas mais comuns de todos os aparelhos. |
| `action_info()` | Tecla i: atualiza o painel da rede. |
| `atual()` | Aparelho selecionado na tabela, ou None. |
| `action_acoes()` | Ctrl+T: abre o menu de ações. |
| `executar(k)` | Recebe a chave escolhida no menu e faz a ação. |
| `salvar()` | Grava o conteúdo da tela em ~/lanscan/, com o dono certo (não root). |
| `visiveis()` | Lista aplicando filtro e ordem escolhidos. |
| `action_filtrar()` / `_ordem()` / `_marcar()` / `_escopo()` | Teclas f/o/m/e. |

### Lanscan

O aplicativo Textual.
