# lanscan

Scanner de rede local para o terminal, com navegação pelo teclado. Mostra quem está na rede, que tipo de aparelho é e quais portas estão abertas. **Cada comando executado aparece na tela**, para você aprender enquanto usa.

Feito para o **Kali Linux**, inclusive o Kali dentro do Windows (WSL).

![Tela do lanscan com dados de exemplo](docs/tela.svg)

> ⚠️ **Use somente em rede sua ou com autorização por escrito do dono.** Varrer rede de terceiros sem permissão pode ser crime. Na primeira vez em cada rede, o programa pergunta se ela é autorizada.

## O que ele faz

- **Painel da rede:** IP, máscara, gateway, DNS, Wi-Fi (no WSL) e IP público.
- **Lista de aparelhos:** IP, MAC, fabricante, nome e um palpite do tipo (iPhone, Android, Chromecast...).
- **Portas abertas:** serviço, versão e uma explicação curta de cada porta conhecida.
- **Ações indexadas por serviço e por aparelho:** catálogo único, com risco em três níveis (🟢 passivo · 🟡 ativo · 🔴 barulhento). Inclui bancos e serviços expostos (MySQL, Redis, MongoDB, SMB, NFS, SNMP, MQTT, ADB...), tentativa de login com `hydra`, testes de credencial padrão e `hping3` (ping TCP/UDP, flood e traceroute).
- **Toda ação mostra o comando antes de rodar.** Risco 1 roda direto; risco 2 pede confirmação; risco 3 avisa que é barulhento e pede confirmação explícita.
- **`--dry-run`:** imprime os comandos e não executa nada — bom para estudar e para testar sem tocar na rede.
- **Filtro, ordenação e marcação de aparelhos**, exportação em JSON/CSV, instantâneo da rede e comparação com o anterior.
- **Escopo:** redes autorizadas em `~/.lanscan-redes`, exclusões em `~/.lanscan-excluir` (um CIDR por linha). Quem está fora aparece marcado e não é varrido.
- **Checagem de dependências:** se falta a ferramenta, a ação avisa e mostra o pacote, em vez de falhar no meio.
- **Relatórios** em texto, salvos em `~/lanscan/`.

## Instalar

```bash
git clone https://github.com/tristank-dev/lanscan.git
cd lanscan
sudo ./install.sh
```

O `install.sh` instala os pacotes pelo `apt` (inclusive `hping3`, `hydra`, clientes de banco e de serviços), copia o programa e o catálogo para `/opt/lanscan` e cria o comando `lanscan`. Se alguma ferramenta faltar depois, a própria ação avisa o pacote. As listas de usuário/senha em `listas/` são **amostras** para o `hydra`; para uso sério, troque por listas maiores. Para remover: `sudo rm -r /opt/lanscan /usr/local/bin/lanscan`.

## Usar

| Comando | O que faz |
|---|---|
| `lanscan` | Abre a tela completa |
| `lanscan 192.168.1.50` | Abre direto um aparelho |
| `lanscan -i` | Mostra só as informações da rede |
| `lanscan --simples` | Versão com menus numerados |
| `lanscan --dry-run` | Mostra os comandos das ações sem executar |

| Tecla | O que faz |
|---|---|
| ↑ ↓ e Enter | Navega e abre |
| Ctrl+T | Menu de ações |
| `r` / `a` / `i` | Varre de novo / portas de todos / atualiza o painel |
| `p` | Procura portas (dentro do aparelho) |
| `f` / `o` / `m` | Filtra / ordena / marca (na lista da rede) |
| `e` | Mostra redes autorizadas e exclusões |
| `c` / `s` | Comando livre / salva (dentro do aparelho ou da porta) |
| `Ctrl+T` → "Ações indexadas" | Catálogo do serviço/aparelho (banner, hydra, hping3...) |
| Esc / `q` | Volta / sai |

## Entenda o código

- [Como funciona](docs/COMO-FUNCIONA.md): o caminho de uma varredura, as decisões e os limites.
- [Referência das funções](docs/REFERENCIA.md): o que cada função recebe e devolve.
- [Guia de estudo](docs/GUIA-DE-ESTUDO.md): repita na mão, um por um, os comandos que o programa roda.

## Privacidade

- O programa consulta **um** serviço externo, o `ipinfo.io`, para mostrar o IP público. Para desligar, faça `public_ip()` devolver um texto fixo em `lanscan.py`.
- Os relatórios têm IP, MAC e nome dos aparelhos. Não publique relatório de rede real.
- `~/.lanscan-redes` guarda as redes que você autorizou; `~/.lanscan-excluir` guarda as faixas a ignorar.

## Limites

- O tipo do aparelho e o sistema são **palpites**, não certezas.
- Aparelho com firewall ou em economia de energia pode não aparecer.
- Só IPv4 e só TCP. O motivo está em [Como funciona](docs/COMO-FUNCIONA.md#por-que-só--st).

## Licença

[MIT](LICENSE). Criado pela Tristan Segurança e Automação, com ajuda de IA (Claude).
