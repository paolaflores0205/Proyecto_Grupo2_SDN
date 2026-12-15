"""Lectura compartida de R4 para la pantalla del expositor. Ninguna escritura remota."""
import json
import subprocess
import threading
import time
from tunel_vnrt import COMMAND

# Sólo salen del laboratorio métricas de los dos servidores, sin IP ni sesiones.
READ = """jq -c 'def sample: {risk_score,tx_mbps,tx_pps,bytes_per_pkt,profile,ewma_mu_mbps,ewma_dyn_mbps_thr,consecutive,recommended_action};
{at:(.ts_utc|sub("[.][0-9]+";"")|sub("[+]00:00$";"Z")|fromdateiso8601),
 now:now, h4:(.servers.h4|sample),h5:(.servers.h5|sample)}' /var/lib/sdn-r4/state.json"""

def read_engine():
    command = ["ssh.exe", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
               "-o", "StrictHostKeyChecking=yes", *COMMAND[-3:], READ]
    raw = subprocess.check_output(command, timeout=9, stderr=subprocess.DEVNULL,
                                  creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    data = json.loads(raw)
    if not (-4 <= data["now"]-data["at"] <= 12):
        return None
    return data


class Engine:
    def __init__(self, reader=read_engine):
        self.reader = reader
        self.lock = threading.Lock()
        self.busy = False
        self.sample = None
        self.retry = self.received = 0

    def current(self):
        with self.lock:
            now = time.monotonic()
            if not self.busy and now >= self.retry:
                self.busy = True
                threading.Thread(target=self._read, daemon=True).start()
            if self.sample and now-self.received+self.sample["now"]-self.sample["at"] <= 12:
                return self.sample
            return None

    def _read(self):
        data = None
        try:
            data = self.reader()
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
            pass
        finally:
            with self.lock:
                self.sample, self.received = data, time.monotonic()
                self.retry = self.received + (3 if data else 8)
                self.busy = False
