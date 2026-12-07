"""Eigen module voor gebruikersauthenticatie en digitale agent-handtekeningen."""

import hashlib
import hmac
import os
import time
from werkzeug.security import check_password_hash, generate_password_hash


def haal_hmac_basis():
    """Haal de gedeelde HMAC-waarde op uit de environment."""
    return os.environ.get('AGENT_HMAC_KEY', 'automation-sprint6-sleutel').encode('utf-8')


def hash_wachtwoord(wachtwoord):
    """Maak een veilige wachtwoord-hash aan."""
    return generate_password_hash(wachtwoord)


def controleer_wachtwoord(wachtwoord_hash, wachtwoord):
    """Controleer of het ingevoerde wachtwoord overeenkomt met de opgeslagen hash."""
    return check_password_hash(wachtwoord_hash, wachtwoord)


def maak_handtekening(hostname, timestamp_str, cpu_val, ram_val):
    """Bereken een HMAC-SHA256 handtekening voor een agent-meting.

    >>> sig = maak_handtekening('pc1', '1700000000', 20.5, 45.0)
    >>> len(sig)
    64
    """
    bericht = f'{hostname}:{timestamp_str}:{cpu_val}:{ram_val}'.encode('utf-8')
    return hmac.new(haal_hmac_basis(), bericht, hashlib.sha256).hexdigest()


def valideer_handtekening(hostname, timestamp_str, cpu_val, ram_val, ontvangen_sig):
    """Controleer of het bericht recent is en een geldige digitale handtekening heeft.

    >>> valideer_handtekening('pc1', '100', 20.5, 45.0, 'ongeldig')
    (False, 'Bericht is te oud')
    """
    try:
        ts = int(timestamp_str)
    except (TypeError, ValueError):
        return False, 'Ongeldige timestamp'

    if abs(int(time.time()) - ts) > 120:
        return False, 'Bericht is te oud'

    verwacht = maak_handtekening(hostname, timestamp_str, cpu_val, ram_val)
    if not hmac.compare_digest(verwacht, str(ontvangen_sig or '')):
        return False, 'Ongeldige digitale handtekening'
    return True, 'OK'
