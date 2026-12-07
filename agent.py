import logging
import platform
import socket
import time
from pathlib import Path

import psutil
import requests

SERVER_URL = "http://192.168.1.196:5000/api/metrics"
INTERVAL = 30

LOG_FILE = Path(__file__).resolve().parent / "agent.log"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE, encoding="utf-8"),
        logging.StreamHandler()
    ]
)

def collect_metrics():
    return {
        "hostname": socket.gethostname(),
        "os": platform.system(),
        "cpu_percent": psutil.cpu_percent(interval=1),
        "ram_percent": psutil.virtual_memory().percent,
        "disk_free_gb": round(
            psutil.disk_usage(Path.home().anchor).free / (1024 ** 3),
            2
        )
    }

def main():
    logging.info("Monitoring-agent gestart")

    while True:
        try:
            data = collect_metrics()

            response = requests.post(
                SERVER_URL,
                json=data,
                timeout=10
            )
            response.raise_for_status()

            logging.info(
                "Verzonden: %s | CPU: %s%% | RAM: %s%% | Vrij: %s GB",
                data["hostname"],
                data["cpu_percent"],
                data["ram_percent"],
                data["disk_free_gb"]
            )

        except (requests.RequestException, OSError) as error:
            logging.error("Monitoringfout: %s", error)

        time.sleep(INTERVAL)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        logging.info("Agent gestopt")
