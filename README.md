# MikroTik IPS Automation — Suricata Edition

Sistema de prevenção de intrusão (IPS) orientado a eventos, que conecta um sensor **Suricata IDS** a um roteador **MikroTik** para detectar e bloquear automaticamente tentativas de ataque em tempo real — com pontuação de ameaça, honeypot (tarpit), geolocalização de atacantes e alertas via Telegram.

Este projeto evoluiu de um monitor por polling simples para uma arquitetura orientada a eventos: o script escuta os logs do Suricata via SSH e reage imediatamente, em vez de checar periodicamente.

## Arquitetura

```
┌─────────────┐      SSH (tail -F)      ┌──────────────────┐
│   Alpine     │ ───────────────────►   │   ips_monitor.py  │
│  + Suricata  │   fast.log em tempo     │   (orquestrador)  │
│    (IDS)     │        real             └─────────┬─────────┘
└─────────────┘                                    │
                                                     │ score de ameaça
                                                     │ atinge o limite
                                                     ▼
                                          ┌────────────────────┐
                                          │  MikroTik RouterOS  │
                                          │  (API - bloqueio)   │
                                          └────────────────────┘
                                                     │
                        ┌────────────────────────────┼────────────────────────────┐
                        ▼                            ▼                            ▼
                ┌───────────────┐          ┌──────────────────┐          ┌──────────────┐
                │ Tarpit (2222)  │          │  SQLite (fila)    │          │  Telegram    │
                │ prende scanners│          │  histórico de     │          │  alerta em   │
                │ com respostas  │          │  incidentes       │          │  tempo real  │
                │ lentas         │          └──────────────────┘          └──────────────┘
                └───────────────┘
```

## Como funciona

1. O script se conecta via **SSH** a um sensor Suricata (ex.: um Alpine Linux rodando Suricata em Docker) e acompanha o log `fast.log` em tempo real (`tail -F`).
2. Cada linha de alerta é interpretada para extrair **IP de origem** e **porta de destino**.
3. Um **motor de threat score** (`ThreatScoreEngine`) acumula pontos por IP dentro de uma janela de tempo deslizante, ponderando portas sensíveis (SSH, Telnet, WinBox, API do MikroTik).
4. Ao ultrapassar o limite configurado, o IP é:
   - Bloqueado automaticamente no MikroTik (`/ip/firewall/address-list`) por 30 minutos;
   - Redirecionado para o módulo **tarpit**, que prende scanners com um banner SSH falso entregue caractere por caractere;
   - Geolocalizado (via `ip-api.com`) e registrado no **SQLite**;
   - Notificado em tempo real via **Telegram**.
5. Uma thread dedicada **sincroniza periodicamente** a lista de bloqueio com o MikroTik, garantindo que IPs cujo bloqueio expirou voltem a ser monitorados normalmente.

## Funcionalidades

- 🔥 Detecção orientada a eventos (SSH + `tail -F`), não por polling
- 📊 Motor de threat score com janela de tempo configurável
- 🛡️ Bloqueio automático via API do MikroTik
- 🍯 Honeypot/tarpit na porta 2222 para prender scanners
- 🌍 Geolocalização de atacantes com cache
- 💾 Persistência assíncrona de incidentes em SQLite (fila, sem travar o loop principal)
- 📲 Alertas em tempo real via Telegram
- 🔄 Sincronização periódica com o MikroTik (corrige bloqueios expirados)
- ♻️ Reconexão automática em caso de queda de SSH ou da API

## Requisitos

- Python 3.9+
- Um roteador MikroTik com API habilitada
- Um sensor Suricata acessível via SSH (testado com Suricata em Docker sobre Alpine Linux)
- Um bot do Telegram (via [@BotFather](https://t.me/BotFather)) e o `chat_id` de destino

## Instalação

```bash
git clone https://github.com/omuamua007/MikroTik-IPS-Automation-with-Python.git
cd MikroTik-IPS-Automation-with-Python
pip install -r requirements.txt
```

## Configuração

Copie o arquivo de exemplo e preencha com seus valores reais:

```bash
cp .env.example .env
```

Edite o `.env`:

```env
TELEGRAM_TOKEN=seu_token_do_botfather_aqui
TELEGRAM_CHAT_ID=seu_chat_id_aqui

MIKROTIK_HOST=192.168.1.6
MIKROTIK_USER=admin
MIKROTIK_PASS=sua_senha_aqui

ALPINE_HOST=192.168.46.101
ALPINE_USER=root
ALPINE_PASS=sua_senha_aqui
SURICATA_LOG_PATH=/var/log/suricata/fast.log
```

> ⚠️ **O arquivo `.env` nunca deve ser commitado.** Ele já está no `.gitignore` deste projeto.

## Uso

```bash
python ips_monitor.py
```

O script vai:
- Conectar ao MikroTik e ao sensor Suricata;
- Subir o servidor de tarpit na porta 2222;
- Começar a escutar o `fast.log` e reagir a alertas em tempo real.

Logs são gravados em `data/secops_ips.log` e o histórico de incidentes em `data/seguranca_soc.db` (SQLite).

## Parâmetros ajustáveis

No topo do script (`ips_monitor.py`):

| Parâmetro | Descrição | Padrão |
|---|---|---|
| `JANELA_TEMPO` | Janela de tempo (segundos) para acumular o threat score | `10` |
| `SCORE_BLOQUEIO` | Pontuação mínima para acionar o bloqueio | `15` |
| `WHITELIST` | IPs que nunca serão bloqueados | `127.0.0.1, 0.0.0.0, 192.168.1.1` |
| `INTERVALO_SYNC_MIKROTIK` | Intervalo (segundos) da sincronização com o MikroTik | `60` |

Portas monitoradas e seus pesos: `22` e `23` (5 pts), `8291` e `8728` (4 pts).

## Estrutura do projeto

```
.
├── ips_monitor.py       # Script principal
├── requirements.txt      # Dependências
├── .env.example          # Modelo de variáveis de ambiente
├── .gitignore
└── data/                 # Gerado automaticamente (logs + banco SQLite, ignorado pelo Git)
```

## Roadmap / próximos passos

- [ ] Dashboard (PyQt/Streamlit) para visualizar incidentes do SQLite em tempo real
- [ ] Suporte a múltiplos sensores Suricata simultâneos
- [ ] Testes automatizados para o parser de log e o threat score engine

## Aviso

Esta ferramenta automatiza bloqueios de rede em tempo real. Teste em ambiente de laboratório antes de usar em produção, e ajuste `WHITELIST` e `SCORE_BLOQUEIO` para o seu contexto — bloqueios mal calibrados podem afetar tráfego legítimo.

## Autor

Desenvolvido por [@omuamua007](https://github.com/omuamua007) — técnico de telecom, estudando redes, segurança e programação.
