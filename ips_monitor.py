import os
import time
import socket
import threading
import logging
import sqlite3
from queue import Queue
from concurrent.futures import ThreadPoolExecutor

import routeros_api
import requests
import paramiko
from dotenv import load_dotenv

# --- CARREGAMENTO DE VARIÁVEIS DE AMBIENTE ---
load_dotenv()

TELEGRAM_TOKEN = os.environ["TELEGRAM_TOKEN"]
TELEGRAM_CHAT_ID = os.environ["TELEGRAM_CHAT_ID"]

HOST = os.environ.get("MIKROTIK_HOST", "192.168.1.6")
MIKROTIK_USER = os.environ.get("MIKROTIK_USER", "admin")
MIKROTIK_PASS = os.environ["MIKROTIK_PASS"]

ALPINE_HOST = os.environ.get("ALPINE_HOST", "192.168.46.101")
ALPINE_USER = os.environ.get("ALPINE_USER", "root")
ALPINE_PASS = os.environ["ALPINE_PASS"]
SURICATA_LOG_PATH = os.environ.get("SURICATA_LOG_PATH", "/var/log/suricata/fast.log")

# --- DIRETÓRIO DE DADOS (criado ANTES do logging, para não gravar fora de "data/") ---
DATA_DIR = "data"
if not os.path.exists(DATA_DIR):
    os.makedirs(DATA_DIR)

DB_NAME = os.path.join(DATA_DIR, "seguranca_soc.db")

# --- CONFIGURAÇÃO DE LOGGING PROFISSIONAL ---
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] (%(threadName)s) %(message)s',
    handlers=[
        logging.FileHandler(os.path.join(DATA_DIR, "secops_ips.log"), encoding='utf-8'),
        logging.StreamHandler()
    ]
)

# --- PARÂMETROS DE SEGURANÇA E CONCORRÊNCIA ---
JANELA_TEMPO = 10
SCORE_BLOQUEIO = 15
WHITELIST = {'127.0.0.1', '0.0.0.0', '192.168.1.1'}
INTERVALO_SYNC_MIKROTIK = 60  # segundos entre sincronizações da lista de bloqueio

# --- GERENCIADORES DE ESTADO E RECURSOS ---
ips_para_tarpit = set()
lock_tarpit = threading.Lock()

ips_bloqueados_atualmente = set()
lock_bloqueados = threading.Lock()

pool_computacional = ThreadPoolExecutor(max_workers=5, thread_name_prefix="Pool-SecOps")
pool_tarpit = ThreadPoolExecutor(max_workers=50, thread_name_prefix="Pool-Tarpit")

db_queue = Queue()
geo_cache = {}
lock_cache = threading.Lock()
http_session = requests.Session()


# --- ENGINE DE THREAT SCORE ---
class ThreatScoreEngine:
    def __init__(self):
        self.historico = {}
        self.lock = threading.Lock()

    def registrar_e_avaliar(self, ip, porta):
        agora = time.time()
        pesos_porta = {'22': 5, '23': 5, '8291': 4, '8728': 4}
        pontos = pesos_porta.get(porta, 1)

        with self.lock:
            if ip not in self.historico:
                self.historico[ip] = []

            self.historico[ip].append((agora, pontos))
            self.historico[ip] = [ev for ev in self.historico[ip] if agora - ev[0] < JANELA_TEMPO]

            score_total = sum(ev[1] for ev in self.historico[ip])
            return score_total

    def limpar_ips_inativos(self):
        agora = time.time()
        with self.lock:
            for ip in list(self.historico.keys()):
                if not self.historico[ip] or (agora - self.historico[ip][-1][0] > JANELA_TEMPO):
                    del self.historico[ip]


threat_engine = ThreatScoreEngine()


# --- MÓDULO DE PERSISTÊNCIA (FILA) ---
def inicializar_banco():
    try:
        with sqlite3.connect(DB_NAME) as conn:
            conn.execute('''
                CREATE TABLE IF NOT EXISTS incidentes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    ip_atacante TEXT, porta_alvo TEXT, localizacao TEXT, acao_tomada TEXT
                )
            ''')
    except sqlite3.Error as e:
        logging.critical(f"Falha fatal ao construir base de dados: {e}")


def db_worker():
    inicializar_banco()
    logging.info("Tratador assíncrono do SQLite inicializado com sucesso.")
    while True:
        dados = db_queue.get()
        if dados is None:
            break
        ip, porta, localizacao, acao = dados
        try:
            with sqlite3.connect(DB_NAME, timeout=10) as conn:
                conn.execute('''
                    INSERT INTO incidentes (ip_atacante, porta_alvo, localizacao, acao_tomada)
                    VALUES (?, ?, ?, ?)
                ''', (ip, porta, localizacao, acao))
                conn.commit()
        except sqlite3.Error as e:
            logging.error(f"Erro ao persistir dados no SQLite via Fila: {e}")
        finally:
            db_queue.task_done()


# --- ENGINES AUXILIARES ---
def obter_geolocalizacao(ip):
    if ip.startswith(('192.168.', '10.', '172.', '127.')):
        return "Rede Privada"

    with lock_cache:
        if ip in geo_cache:
            return geo_cache[ip]

    try:
        resposta = http_session.get(f"http://ip-api.com/json/{ip}", timeout=3).json()
        if resposta.get('status') == 'success':
            resultado = f"{resposta.get('country', 'Desconhecido')} - {resposta.get('org', 'Desconhecido')}"
            with lock_cache:
                geo_cache[ip] = resultado
            return resultado
    except requests.RequestException as e:
        logging.warning(f"Falha de comunicação com API GeoIP para {ip}: {e}")
    return "Desconhecida"


def enviar_alerta_telegram(mensagem):
    url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
    payload = {"chat_id": TELEGRAM_CHAT_ID, "text": mensagem, "parse_mode": "Markdown"}
    try:
        resposta = http_session.post(url, json=payload, timeout=4)
        resposta.raise_for_status()
    except requests.RequestException as e:
        logging.error(f"Sistema falhou ao despachar notificação para o Telegram: {e}")


# --- MÓDULO DE DEFESA ATIVA (TARPIT) ---
def lidar_com_cliente_tarpit(client_socket, ip_atacante):
    try:
        client_socket.settimeout(5)
        with lock_tarpit:
            alvo_valido = ip_atacante in ips_para_tarpit

        if alvo_valido:
            banner = "SSH-2.0-OpenSSH_8.4p1\r\n"
            for char in banner:
                client_socket.send(char.encode())
                time.sleep(1.2)
    except (socket.error, socket.timeout) as e:
        logging.debug(f"Conexão de tarpit encerrada para {ip_atacante}: {e}")
    finally:
        try:
            client_socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        client_socket.close()


def rodar_tarpit():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server.bind(('0.0.0.0', 2222))
        server.listen(128)
        logging.info("Módulo Tarpit ativado e escutando na porta interna 2222.")
    except socket.error as e:
        logging.critical(f"Não foi possível subir o servidor Tarpit: {e}")
        return

    while True:
        try:
            client_socket, client_address = server.accept()
            ip_atacante = client_address[0]
            pool_tarpit.submit(lidar_com_cliente_tarpit, client_socket, ip_atacante)
        except socket.error as e:
            logging.error(f"Instabilidade detectada no laço do Tarpit: {e}")
            time.sleep(1)


# --- PIPELINE DE NOTIFICAÇÃO E REAÇÃO ---
def processar_e_notificar_ataque(ip_origem, porta_destino):
    geo_info = obter_geolocalizacao(ip_origem)
    acao = "Bloqueio SecOps 30min + Redirecionamento Tarpit"

    db_queue.put((ip_origem, porta_destino, geo_info, acao))

    msg_alerta = (
        f"🚨 *SISTEMA IPS: INTRUSÃO MITIGADA EM TEMPO REAL!*\n\n"
        f"🌐 *IP:* `{ip_origem}`\n"
        f"📍 *Origem:* `{geo_info}`\n"
        f"🚪 *Porta:* `{porta_destino}`\n"
        f"🛡️ *Ação:* {acao}\n"
        f"📊 *Status:* Evento capturado via Suricata IDS."
    )
    enviar_alerta_telegram(msg_alerta)


def coletor_lixo_loop():
    while True:
        time.sleep(300)
        threat_engine.limpar_ips_inativos()
        logging.info("Limpeza programada da memória do Threat Engine executada.")


# --- SINCRONIZADOR PERIÓDICO COM O MIKROTIK ---
# Corrige o bug em que um IP, uma vez bloqueado, ficava "preso" na memória
# do script mesmo depois que o bloqueio expirava (timeout de 30min) no MikroTik.
def sincronizador_mikrotik_loop():
    while True:
        try:
            conn = routeros_api.RouterOsApiPool(
                HOST, username=MIKROTIK_USER, password=MIKROTIK_PASS, plaintext_login=True
            )
            api = conn.get_api()
            resource = api.get_resource('/ip/firewall/address-list')
            lista_atual = resource.get()
            ips_ativos = {item.get('address') for item in lista_atual if item.get('list') == 'BLOQUEIO_AUTOMATICO'}

            with lock_bloqueados:
                removidos = ips_bloqueados_atualmente - ips_ativos
                ips_bloqueados_atualmente.clear()
                ips_bloqueados_atualmente.update(ips_ativos)

            with lock_tarpit:
                ips_para_tarpit.clear()
                ips_para_tarpit.update(ips_ativos)

            if removidos:
                logging.info(f"Sincronização: {len(removidos)} IP(s) expiraram no MikroTik e voltaram a ser monitorados: {removidos}")

            conn.disconnect()
        except Exception as e:
            logging.warning(f"Falha ao sincronizar lista de bloqueio com o MikroTik: {e}")

        time.sleep(INTERVALO_SYNC_MIKROTIK)


# --- PARSER DE LOG DO SURICATA ---
def extrair_dados_alerta(linha_log):
    """
    Exemplo de linha do fast.log:
    06/04/2026-11:30:22.123456  [**] [1:2210045:2] SURICATA Portscan [**]
    [Classification: ...] [Priority: 3] {TCP} 192.168.46.50:43210 -> 192.168.1.1:22

    Retorna (None, None) para linhas que não trazem um par IP:porta -> IP:porta
    reconhecível (ex.: alertas de decodificação/engine sem endereços).
    """
    if "->" not in linha_log:
        return None, None

    try:
        partes = linha_log.split("}")[-1].strip()
        origem, destino = partes.split("->")
        ip_origem = origem.strip().split(":")[0]
        porta_destino = destino.strip().split(":")[-1]
        return ip_origem, porta_destino
    except (ValueError, IndexError) as e:
        logging.debug(f"Linha de log não pôde ser parseada: {linha_log.strip()} ({e})")
        return None, None


# --- LOOP CENTRAL VIA SSH ---
def main():
    logging.info("Iniciando Orquestrador SOC baseado em Eventos de IDS.")

    threading.Thread(target=db_worker, name="DB-Worker", daemon=True).start()
    threading.Thread(target=rodar_tarpit, name="Tarpit-Server", daemon=True).start()
    threading.Thread(target=coletor_lixo_loop, name="GC-Thread", daemon=True).start()
    threading.Thread(target=sincronizador_mikrotik_loop, name="Sync-MikroTik", daemon=True).start()

    while True:
        try:
            # Conecta na API do MikroTik para estar pronto para bloquear
            connection = routeros_api.RouterOsApiPool(
                HOST, username=MIKROTIK_USER, password=MIKROTIK_PASS, plaintext_login=True
            )
            api = connection.get_api()
            resource_address_list = api.get_resource('/ip/firewall/address-list')

            # Abre conexão SSH com o Alpine para ler o Log do Suricata
            ssh = paramiko.SSHClient()
            ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            logging.info(f"Conectando via SSH ao Sensor IDS em {ALPINE_HOST}...")
            ssh.connect(ALPINE_HOST, username=ALPINE_USER, password=ALPINE_PASS, timeout=10)

            # Keepalive evita que o loop trave indefinidamente numa conexão morta
            transport = ssh.get_transport()
            if transport is not None:
                transport.set_keepalive(15)

            stdin, stdout, stderr = ssh.exec_command(f"tail -F {SURICATA_LOG_PATH}")
            logging.info("🔥 SOC conectado ao Suricata! Ouvindo tráfego em tempo real...")

            for linha in stdout:
                if not linha.strip():
                    continue

                ip_origem, porta_destino = extrair_dados_alerta(linha)

                if not ip_origem or ip_origem in WHITELIST:
                    continue

                logging.info(f"🚨 Alerta recebido do Suricata: Origem={ip_origem} -> Porta Alvo={porta_destino}")

                if porta_destino in {'22', '23', '8291', '8728'}:
                    score_atual = threat_engine.registrar_e_avaliar(ip_origem, porta_destino)

                    with lock_bloqueados:
                        ja_bloqueado = ip_origem in ips_bloqueados_atualmente

                    if score_atual >= SCORE_BLOQUEIO and not ja_bloqueado:
                        logging.warning(f"💥 IP {ip_origem} atingiu o limite de ameaça! Score: {score_atual}. Bloqueando...")

                        try:
                            resource_address_list.add(
                                list='BLOQUEIO_AUTOMATICO', address=ip_origem, timeout='00:30:00'
                            )
                            with lock_bloqueados:
                                ips_bloqueados_atualmente.add(ip_origem)

                            with lock_tarpit:
                                ips_para_tarpit.add(ip_origem)

                            pool_computacional.submit(processar_e_notificar_ataque, ip_origem, porta_destino)

                        except Exception as err:
                            logging.error(f"Erro ao interagir com API do MikroTik para bloquear {ip_origem}: {err}")

        except (routeros_api.exceptions.RouterOsApiConnectionError, socket.error, paramiko.SSHException) as e:
            logging.error(f"Instabilidade ou queda de conexão com os sensores: {e}. Reconectando infraestrutura em 10s...")
            time.sleep(10)
        except KeyboardInterrupt:
            logging.info("Interrupção manual recebida. Finalizando módulos...")
            pool_computacional.shutdown(wait=True)
            pool_tarpit.shutdown(wait=False)
            break
        except Exception as e:
            logging.critical(f"Falha crítica e inesperada no laço principal do IPS: {e}")
            time.sleep(5)


if __name__ == "__main__":
    main()
