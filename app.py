"""Hoofdapplicatie voor System Monitoring met beveiliging en real-time grafieken."""

from datetime import datetime, timedelta, timezone
from functools import wraps
import logging
import math
import os
from pathlib import Path
import time

from flask import (
    Flask,
    Response,
    jsonify,
    redirect,
    render_template,
    render_template_string,
    request,
    session,
    url_for,
)
import pymysql

from grafieken_module import maak_agent_grafiek
from security_module import (
    controleer_wachtwoord,
    hash_wachtwoord,
    valideer_handtekening,
)

app = Flask(__name__)
app.secret_key = os.environ.get('FLASK_SECRET') or os.urandom(24).hex()

DATA_DIR = Path(__file__).parent / 'data'
DATA_DIR.mkdir(exist_ok=True)

logging.basicConfig(
    filename=str(DATA_DIR / 'server.log'),
    level=logging.INFO,
    format='%(asctime)s %(levelname)s %(message)s',
)

DB_CONFIG = {
    'host': os.environ.get('DB_HOST', 'db'),
    'port': int(os.environ.get('DB_PORT', '3306')),
    'user': os.environ.get('DB_USER', 'monitoring'),
    'password': os.environ.get('DB_PASSWORD', ''),
    'database': os.environ.get('DB_NAME', 'monitoring'),
    'charset': 'utf8mb4',
    'cursorclass': pymysql.cursors.DictCursor,
}

ONLINE_SECONDS = 90
HISTORY_ROWS = 15

SCHEMA = [
    """
    CREATE TABLE IF NOT EXISTS gebruikers (
        id INT AUTO_INCREMENT PRIMARY KEY,
        gebruikersnaam VARCHAR(100) NOT NULL UNIQUE,
        wachtwoord_hash VARCHAR(255) NOT NULL,
        rol VARCHAR(50) NOT NULL DEFAULT 'gebruiker'
    ) ENGINE=InnoDB
    """,
    """
    CREATE TABLE IF NOT EXISTS agents (
        id INT AUTO_INCREMENT PRIMARY KEY,
        hostname VARCHAR(100) NOT NULL UNIQUE,
        os VARCHAR(100) NOT NULL,
        os_version VARCHAR(200) NULL,
        ip_address VARCHAR(45) NULL,
        cpu_cores INT NULL,
        ram_total_gb DOUBLE NULL,
        disk_total_gb DOUBLE NULL,
        first_seen DATETIME(6) NOT NULL,
        last_seen DATETIME(6) NOT NULL
    ) ENGINE=InnoDB
    """,
    """
    CREATE TABLE IF NOT EXISTS metingen (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        agent_id INT NOT NULL,
        timestamp DATETIME(6) NOT NULL,
        cpu_percent DOUBLE NOT NULL,
        ram_percent DOUBLE NOT NULL,
        disk_free_gb DOUBLE NOT NULL,
        disk_percent DOUBLE NULL,
        uptime_seconds BIGINT NULL,
        process_count INT NULL,
        users_logged_in INT NULL,
        net_sent_mb DOUBLE NULL,
        net_recv_mb DOUBLE NULL,
        INDEX idx_agent_tijd (agent_id, timestamp),
        CONSTRAINT fk_metingen_agent FOREIGN KEY (agent_id)
            REFERENCES agents(id) ON DELETE CASCADE
    ) ENGINE=InnoDB
    """,
]

METRIC_FIELDS = {
    'cpu_percent': (100, False, True),
    'ram_percent': (100, False, True),
    'disk_free_gb': (None, False, True),
    'disk_percent': (100, False, False),
    'uptime_seconds': (None, True, False),
    'process_count': (None, True, False),
    'users_logged_in': (None, True, False),
    'net_sent_mb': (None, False, False),
    'net_recv_mb': (None, False, False),
}
AGENT_FIELDS = {
    'cpu_cores': (None, True, False),
    'ram_total_gb': (None, False, False),
    'disk_total_gb': (None, False, False),
}


def get_db():
    """Maak verbinding met MariaDB."""
    return pymysql.connect(**DB_CONFIG)


def init_db(retries=30, wait=2):
    """Wacht tot MariaDB klaar is, maak tabellen aan en maak een standaard admin aan."""
    for attempt in range(1, retries + 1):
        try:
            conn = get_db()
            break
        except pymysql.err.OperationalError as error:
            logging.warning('DB poging %s/%s mislukt: %s', attempt, retries, error)
            time.sleep(wait)
    else:
        raise RuntimeError('Kan geen verbinding maken met de database')

    try:
        with conn.cursor() as cur:
            for statement in SCHEMA:
                cur.execute(statement)
            cur.execute('SELECT id FROM gebruikers WHERE gebruikersnaam = %s', ('admin',))
            if not cur.fetchone():
                standaard_ww = os.environ.get('ADMIN_INIT_PW', 'Admin123!')
                cur.execute(
                    'INSERT INTO gebruikers (gebruikersnaam, wachtwoord_hash, rol) '
                    'VALUES (%s, %s, %s)',
                    ('admin', hash_wachtwoord(standaard_ww), 'admin'),
                )
        conn.commit()
    finally:
        conn.close()


def login_vereist(func):
    """Decorator die controleert of een gebruiker is ingelogd."""
    @wraps(func)
    def wrapper(*args, **kwargs):
        if 'gebruiker' not in session:
            return redirect(url_for('login'))
        return func(*args, **kwargs)
    return wrapper


def utcnow():
    """Geef huidige UTC-tijd terug zonder tijdzone-object."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def iso(value):
    """Zet datetime om naar ISO-string."""
    return value.replace(tzinfo=timezone.utc).isoformat() if value else None


def parse_number(value, high=None, integer=False):
    """Valideer en converteer een numerieke invoerwaarde."""
    number = float(value)
    if not math.isfinite(number) or number < 0 or (high is not None and number > high):
        raise ValueError('buiten bereik')
    return int(number) if integer else number


def parse_fields(data, spec):
    """Valideer een dictionary van velden volgens specificatie."""
    result = {}
    for name, (high, integer, required) in spec.items():
        value = data.get(name)
        if value is None:
            if required:
                raise KeyError(name)
            result[name] = None
        else:
            result[name] = parse_number(value, high, integer)
    return result


def clean_text(value, max_len):
    """Schoon tekstinvoer op en begrens de lengte."""
    if value is None:
        return None
    text = str(value).strip()[:max_len]
    return text or None


if os.environ.get('SKIP_DB_INIT') != '1':
    init_db()


@app.route('/login', methods=['GET', 'POST'])
def login():
    """Inlogpagina voor gebruikers."""
    fout = ''
    if request.method == 'POST':
        naam = clean_text(request.form.get('gebruikersnaam'), 100)
        ww = request.form.get('wachtwoord', '')
        conn = get_db()
        try:
            with conn.cursor() as cur:
                cur.execute('SELECT * FROM gebruikers WHERE gebruikersnaam = %s', (naam,))
                user = cur.fetchone()
        finally:
            conn.close()

        if user and controleer_wachtwoord(user['wachtwoord_hash'], ww):
            session['gebruiker'] = user['gebruikersnaam']
            session['rol'] = user['rol']
            return redirect(url_for('home'))
        fout = 'Ongeldige gebruikersnaam of wachtwoord.'

    return render_template_string(
        """<!doctype html><html lang="nl"><head><meta charset="utf-8"><title>Inloggen</title>
        <style>body{background:#0b1220;color:#eef4ff;font-family:Arial;display:flex;
        justify-content:center;align-items:center;height:100vh;margin:0}
        form{background:#141f30;padding:32px;border-radius:16px;width:320px}
        input,button{width:100%;padding:10px;margin:8px 0;border-radius:8px;box-sizing:border-box}
        input{background:#0f1a2a;border:1px solid #273449;color:#eef4ff}
        button{background:#5eead4;color:#0b1220;font-weight:bold;border:none;cursor:pointer}
        </style></head><body><form method="post"><h2>Inloggen</h2>
        <p style="color:#fca5a5">{{ fout }}</p>
        <input name="gebruikersnaam" placeholder="Gebruikersnaam" required>
        <input type="password" name="wachtwoord" placeholder="Wachtwoord" required>
        <button type="submit">Inloggen</button></form></body></html>""",
        fout=fout,
    )


@app.route('/logout')
def logout():
    """Log de huidige gebruiker uit."""
    session.clear()
    return redirect(url_for('login'))


@app.route('/gebruikers', methods=['GET', 'POST'])
@login_vereist
def gebruikers():
    """Gebruikersbeheer voor het toevoegen en verwijderen van accounts."""
    melding = ''
    conn = get_db()
    try:
        with conn.cursor() as cur:
            if request.method == 'POST':
                actie = request.form.get('actie')
                if actie == 'toevoegen':
                    naam = clean_text(request.form.get('gebruikersnaam'), 100)
                    ww = request.form.get('wachtwoord', '')
                    rol = clean_text(request.form.get('rol'), 50) or 'gebruiker'
                    if naam and ww:
                        cur.execute(
                            'INSERT IGNORE INTO gebruikers '
                            '(gebruikersnaam, wachtwoord_hash, rol) VALUES (%s, %s, %s)',
                            (naam, hash_wachtwoord(ww), rol),
                        )
                        melding = f'Gebruiker {naam} opgeslagen.'
                elif actie == 'verwijderen':
                    uid = request.form.get('id')
                    cur.execute('DELETE FROM gebruikers WHERE id = %s', (uid,))
                    melding = 'Gebruiker verwijderd.'
            conn.commit()
            cur.execute('SELECT id, gebruikersnaam, rol FROM gebruikers ORDER BY id')
            lijst = cur.fetchall()
    finally:
        conn.close()

    return render_template_string(
        """<!doctype html><html lang="nl"><head><meta charset="utf-8"><title>Gebruikers</title>
        <style>body{background:#0b1220;color:#eef4ff;font-family:Arial;padding:40px;max-width:800px;margin:auto}
        a{color:#5eead4}table{width:100%;border-collapse:collapse;background:#141f30;margin:20px 0}
        th,td{padding:10px;border:1px solid #273449;text-align:left}
        input,select,button{padding:8px;border-radius:6px;background:#141f30;color:#eef4ff}
        button{background:#5eead4;color:#0b1220;font-weight:bold;cursor:pointer}
        </style></head><body>
        <p><b>{{ g }}</b> | <a href="/">Dashboard</a> | <a href="/logout">Uitloggen</a></p>
        <h2>Gebruikersbeheer</h2><p style="color:#5eead4">{{ melding }}</p>
        <table><tr><th>Gebruiker</th><th>Rol</th><th>Actie</th></tr>
        {% for u in lijst %}<tr><td>{{ u['gebruikersnaam'] }}</td><td>{{ u['rol'] }}</td>
        <td>{% if u['gebruikersnaam'] != 'admin' %}<form method="post" style="margin:0">
        <input type="hidden" name="actie" value="verwijderen">
        <input type="hidden" name="id" value="{{ u['id'] }}">
        <button type="submit">Verwijderen</button></form>{% endif %}</td></tr>{% endfor %}</table>
        <h3>Gebruiker toevoegen</h3><form method="post">
        <input type="hidden" name="actie" value="toevoegen">
        <input name="gebruikersnaam" placeholder="Naam" required>
        <input type="password" name="wachtwoord" placeholder="Wachtwoord" required>
        <select name='rol'><option>gebruiker</option><option>admin</option></select>
        <button type="submit">Toevoegen</button></form></body></html>""",
        g=session['gebruiker'],
        lijst=lijst,
        melding=melding,
    )


@app.route('/')
@login_vereist
def home():
    """Hoofdpagina met real-time grafieken en tabel."""
    return render_template('index.html', gebruiker=session['gebruiker'])


@app.route('/health')
def health():
    """Healthcheck endpoint."""
    try:
        conn = get_db()
        conn.ping()
        conn.close()
        return jsonify(status='ok', database='ok')
    except pymysql.MySQLError:
        return jsonify(status='error', database='niet bereikbaar'), 503


@app.route('/api/grafiek/<int:agent_id>.png')
@login_vereist
def agent_grafiek(agent_id):
    """Genereer real-time grafieken voor een specifieke agent."""
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute('SELECT hostname FROM agents WHERE id = %s', (agent_id,))
            agent = cur.fetchone()
            if not agent:
                return jsonify(error='Agent niet gevonden'), 404

            cur.execute(
                'SELECT timestamp, cpu_percent, ram_percent, disk_percent '
                'FROM metingen WHERE agent_id = %s ORDER BY timestamp DESC LIMIT 15',
                (agent_id,),
            )
            rijen = list(reversed(cur.fetchall()))
    finally:
        conn.close()

    tijden = [r['timestamp'].strftime('%H:%M:%S') for r in rijen] or ['00:00:00']
    cpu = [r['cpu_percent'] for r in rijen] or [0.0]
    ram = [r['ram_percent'] for r in rijen] or [0.0]
    schijf = [r['disk_percent'] or 0.0 for r in rijen] or [0.0]

    afbeelding, mime = maak_agent_grafiek(agent['hostname'], tijden, cpu, ram, schijf)
    return Response(afbeelding, mimetype=mime)


@app.route('/api/metrics', methods=['POST'])
def receive_metrics():
    """Ontvang meetgegevens van een agent met digitale handtekeningcontrole."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error='JSON vereist'), 400

    hostname = clean_text(data.get('hostname'), 100)
    os_name = clean_text(data.get('os'), 100)
    if not hostname or not os_name:
        return jsonify(error='Meetgegevens ontbreken'), 400

    try:
        metrics = parse_fields(data, METRIC_FIELDS)
        specs = parse_fields(data, AGENT_FIELDS)
    except KeyError:
        return jsonify(error='Meetgegevens ontbreken'), 400
    except (TypeError, ValueError, OverflowError):
        return jsonify(error='Ongeldige meetwaarden'), 400

    ts_header = request.headers.get('X-Timestamp') or data.get('timestamp')
    sig_header = request.headers.get('X-Signature') or data.get('signature')
    if ts_header and sig_header:
        geldig, reden = valideer_handtekening(
            hostname, ts_header, metrics['cpu_percent'], metrics['ram_percent'], sig_header
        )
        if not geldig:
            return jsonify(error=reden), 403
    elif os.environ.get('REQUIRE_SIGNATURE', '0') == '1':
        return jsonify(error='Digitale handtekening ontbreekt'), 403

    now = utcnow()
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO agents (hostname, os, os_version, ip_address, cpu_cores,
                                    ram_total_gb, disk_total_gb, first_seen, last_seen)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON DUPLICATE KEY UPDATE
                    os = VALUES(os), os_version = VALUES(os_version),
                    ip_address = VALUES(ip_address), cpu_cores = VALUES(cpu_cores),
                    ram_total_gb = VALUES(ram_total_gb), disk_total_gb = VALUES(disk_total_gb),
                    last_seen = VALUES(last_seen), id = LAST_INSERT_ID(id)
                """,
                (
                    hostname,
                    os_name,
                    clean_text(data.get('os_version'), 200),
                    clean_text(data.get('ip_address'), 45) or request.remote_addr,
                    specs['cpu_cores'],
                    specs['ram_total_gb'],
                    specs['disk_total_gb'],
                    now,
                    now,
                ),
            )
            agent_id = cur.lastrowid

            columns = list(METRIC_FIELDS)
            sql = (
                "INSERT INTO metingen (agent_id, timestamp, cpu_percent, ram_percent, "
                "disk_free_gb, disk_percent, uptime_seconds, process_count, "
                "users_logged_in, net_sent_mb, net_recv_mb) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"
            )
            cur.execute(sql, (agent_id, now, *[metrics[c] for c in columns]))
        conn.commit()
    except pymysql.MySQLError as error:
        conn.rollback()
        logging.error('Databasefout bij meting van %s: %s', hostname, error)
        return jsonify(error='Databasefout'), 500
    finally:
        conn.close()

    return jsonify(status='success'), 201


@app.route('/api/overview')
@login_vereist
def overview():
    """Geef JSON-overzicht van alle agents en hun recente metingen."""
    now = utcnow()
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute('SELECT * FROM agents')
            agents = cur.fetchall()

            for agent in agents:
                cur.execute(
                    """
                    SELECT timestamp, cpu_percent, ram_percent, disk_free_gb,
                           disk_percent, uptime_seconds, process_count, users_logged_in,
                           net_sent_mb, net_recv_mb
                    FROM metingen WHERE agent_id = %s
                    ORDER BY timestamp DESC LIMIT %s
                    """,
                    (agent['id'], HISTORY_ROWS),
                )
                rows = cur.fetchall()
                for row in rows:
                    row['timestamp'] = iso(row['timestamp'])
                agent['metingen'] = rows

                cur.execute(
                    """
                    SELECT COUNT(*) AS aantal,
                           AVG(cpu_percent) AS cpu_gem, MAX(cpu_percent) AS cpu_max,
                           AVG(ram_percent) AS ram_gem, MAX(ram_percent) AS ram_max
                    FROM metingen WHERE agent_id = %s AND timestamp >= %s
                    """,
                    (agent['id'], now - timedelta(hours=1)),
                )
                agent['laatste_uur'] = cur.fetchone()

                cur.execute(
                    'SELECT COUNT(*) AS totaal FROM metingen WHERE agent_id = %s',
                    (agent['id'],),
                )
                agent['metingen_totaal'] = cur.fetchone()['totaal']

                agent['online'] = 0 <= (now - agent['last_seen']).total_seconds() <= ONLINE_SECONDS
                agent['first_seen'] = iso(agent['first_seen'])
                agent['last_seen'] = iso(agent['last_seen'])
    finally:
        conn.close()

    agents.sort(key=lambda a: (not a['online'], a['hostname'].lower()))
    return jsonify(devices=agents, updated_at=iso(now))


if __name__ == '__main__':
    app.run(host=os.environ.get('FLASK_HOST', '127.0.0.1'), port=5000)
