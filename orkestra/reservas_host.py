"""Registro de reserva del host. Su llamador mantiene flock durante la operación."""
import json
import math
import os
import time


class HostBusy(RuntimeError):
    pass


class LeaseLost(RuntimeError):
    pass


class HostReservation:
    def __init__(self, directory, clock=time.time):
        self.owner = directory / 'owner'
        self.metadata = directory / 'reservation.json'
        self.clock = clock

    def read(self):
        if not self.owner.exists():
            return None
        lease = self.owner.read_text().strip()
        try:
            value = json.loads(self.metadata.read_text())
            numbers = [value[key] for key in ('started', 'end', 'seen')]
            if (value['lease'] == lease and value['kind'] in ('mobile', 'desktop')
                    and all(type(n) in (int, float) and math.isfinite(n) for n in numbers)
                    and value['started'] <= value['seen'] <= value['end']
                    and 0 < value['end'] - value['started'] <= 300):
                return value
        except (OSError, ValueError, KeyError, TypeError):
            pass
        # Old runners have only an owner file. Preserve their maximum turn.
        started = self.owner.stat().st_mtime
        return {'lease': lease, 'kind': 'legacy', 'started': started,
                'seen': started, 'end': started + 300, 'ready': True}

    def active(self, value):
        now = self.clock()
        idle = 300 if value and value['kind'] == 'legacy' else 90
        return bool(value and value['started'] <= now < value['end']
                    and now < value['seen'] + idle)

    def _save(self, value):
        temporary = self.metadata.with_suffix('.tmp')
        temporary.write_text(json.dumps(value), encoding='utf-8')
        os.chmod(temporary, 0o600)
        temporary.replace(self.metadata)

    def claim(self, lease, kind='mobile'):
        if (len(lease) != 32 or any(c not in '0123456789abcdef' for c in lease)
                or kind not in ('mobile', 'desktop')):
            raise ValueError('reservation')
        previous = self.read()
        if self.active(previous):
            if previous['lease'] != lease or previous['kind'] != kind:
                return 'busy'
            return 'ready' if previous.get('ready') else 'prepare'
        now = self.clock()
        self.owner.write_text(lease, encoding='ascii')
        os.chmod(self.owner, 0o600)
        self._save({'lease': lease, 'kind': kind, 'started': now,
                    'seen': now, 'end': now + (300 if kind == 'mobile' else 90),
                    'ready': False})
        return 'prepare'

    def owned_by(self, lease):
        return self.owner.exists() and self.owner.read_text().strip() == lease

    def ready(self, lease):
        value = self.read()
        if not value or value['lease'] != lease:
            raise ValueError('owner')
        value['ready'], value['seen'] = True, min(self.clock(), value['end'])
        self._save(value)

    def renew(self, lease):
        value = self.read()
        if not self.active(value) or value['lease'] != lease or not value.get('ready'):
            return False
        value['seen'] = self.clock()
        self._save(value)
        return True

    def release(self, lease):
        if not self.owned_by(lease):
            return False
        self.owner.unlink()
        self.metadata.unlink(missing_ok=True)
        return True
