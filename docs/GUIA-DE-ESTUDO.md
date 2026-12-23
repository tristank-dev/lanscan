# Guia de estudo

Faça na mão o que o lanscan faz sozinho. Pratique **na sua rede**. Troque `eth0`, `192.168.1.1` e `192.168.1.50` pelos seus valores.

## 1. Onde eu estou?

```bash
ip route show default      # interface e gateway
ip addr show eth0          # IP, máscara e MAC
```

**Entenda:** `/24` quer dizer 254 endereços úteis. O gateway é a porta de saída para a internet.

## 2. Quem mais está aqui?

```bash
sudo arp-scan -I eth0 --localnet
ip neigh                   # quem o Linux já conhece
```

**Entenda:** o ARP traduz IP em MAC e só funciona dentro da mesma rede. Por isso acha até quem bloqueia ping.

## 3. Quem fabricou? Qual o nome?

```bash
grep -i "AABBCC" /usr/share/ieee-data/oui.csv      # 6 primeiros dígitos do MAC
dig +short -x 192.168.1.50 @192.168.1.1            # DNS reverso no gateway
nbtscan 192.168.1.0/24                             # nomes Windows
dig +short -p 5353 @192.168.1.50 -x 192.168.1.50   # nome mDNS (.local)
```

**Entenda:** se o segundo dígito do MAC for 2, 6, A ou E, o endereço é aleatório.

## 4. Que portas estão abertas?

```bash
nmap -sT --open -n -Pn --top-ports 1000 192.168.1.50
nmap -sT -sV -n -Pn -p 80,443 192.168.1.50
```

| Opção | Significado |
|---|---|
| `-sT` | Completa a conexão TCP |
| `-sV` | Pergunta a versão do serviço |
| `--open` | Mostra só porta aberta |
| `-n` / `-Pn` | Não resolve nomes / não testa ping antes |

## 5. O que tem nessa porta?

```bash
nc -v 192.168.1.50 22                        # o que o serviço diz ao conectar
curl -skI http://192.168.1.50/               # cabeçalhos do site
nmap -sT -p 22 --script ssh2-enum-algos 192.168.1.50
echo | openssl s_client -connect 192.168.1.50:443 2>/dev/null | openssl x509 -noout -dates -subject
```

## 6. Que sistema é?

```bash
ping -c 3 192.168.1.50     # olhe o ttl=
```

**Entenda:** cada sistema começa com um TTL. Até 64 costuma ser Linux ou celular, até 128 Windows, até 255 equipamento de rede. É só uma pista.

## Exercícios

1. Ache o roteador e veja se ele tem Telnet (23) ou FTP (21) aberto. Se tiver, desligue.
2. Ache seu celular sem olhar o IP nele. Que pista você usou?
3. Rode `lanscan`, salve o relatório, ligue outro aparelho e rode de novo. O que mudou?
4. Acrescente uma porta em `DICAS`, no `lanscan.py`, e veja a explicação aparecer.
5. Crie uma regra nova em `classificar()` para um aparelho da sua casa.
