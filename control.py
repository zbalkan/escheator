"""Read-only bounded local control interface. All dispatch runs on the owner thread."""
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import selectors
import socket
import stat
import struct
import os
import time

from escheator import VERSION, name

PROTOCOL = 1
MAX_REQUEST = 4096
MAX_RESPONSE = 1024 * 1024
MAX_PEERS = 8
PEER_SECONDS = 5
DEFAULT_SOCKET = Path('/run/escheator/control.sock')
FIELDS = {'source': 'source_type', 'target': 'target_type', 'class': 'object_class', 'permission': 'permission'}
COLUMNS = ','.join(FIELDS.values())
LISTS = {'inventory': '', 'activity': 'WHERE observed', 'pending': 'WHERE NOT observed',
         'review': 'JOIN last_review USING (id)'}


def error(code, message):
    return {'version': PROTOCOL, 'ok': False, 'error': {'code': code, 'message': message}}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate key')
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError('invalid JSON constant')


def parse_json(raw):
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object, parse_constant=reject_constant)


def list_options(options):
    if set(options) - (set(FIELDS) | {'limit', 'offset'}):
        raise ValueError('unknown option')
    limit, offset = options.get('limit', 100), options.get('offset', 0)
    if type(limit) is not int or not 1 <= limit <= 256 or type(offset) is not int or not 0 <= offset <= 1000000:
        raise ValueError('invalid page')
    filters = {key: name(options[key]) for key in FIELDS if key in options}
    return limit, offset, filters


def grant_page(store, command, page):
    limit, offset, filters = page
    clause = LISTS[command]
    if filters:
        clause += (' AND ' if 'WHERE' in clause else ' WHERE ') + ' AND '.join(FIELDS[k] + '=?' for k in filters)
    # All SQL identifiers are fixed constants; every external value is bound.
    rows = store.db.execute(f'SELECT {COLUMNS} FROM inventory {clause} ORDER BY {COLUMNS} LIMIT ? OFFSET ?',
                            [*filters.values(), limit+1, offset]).fetchall()
    state = store.state()
    return {'items': [dict(zip(FIELDS.values(), row)) for row in rows[:limit]],
            'next_offset': offset+limit if len(rows) > limit else None,
            'generation': state['generation'], 'cycle': state['cycle'], 'review_cycle': state['review_cycle']}


def handle_request(raw, store, cfg, snapshot):
    try:
        if len(raw) > MAX_REQUEST or not raw.endswith(b'\n') or b'\n' in raw[:-1]:
            raise ValueError('invalid frame')
        obj = parse_json(raw)
        if not isinstance(obj, dict) or set(obj) - {'version','command','options'}:
            raise ValueError('invalid fields')
        if type(obj.get('version')) is not int or not isinstance(obj.get('command'), str):
            raise ValueError('invalid version or command')
        if obj['version'] != PROTOCOL:
            return error('unsupported_version', 'unsupported protocol version')
        cmd, opts = obj['command'], obj.get('options', {})
        if not isinstance(opts, dict):
            raise ValueError('options must be an object')
        if cmd in LISTS:
            page = list_options(opts)
        elif cmd in ('status','export','health','config','version'):
            if opts:
                raise ValueError('unexpected options')
        else:
            return error('unknown_command', 'unknown read-only command')
    except (ValueError, UnicodeError, RecursionError):
        return error('invalid_request', 'invalid request or options')
    try:
        if cmd in LISTS:
            result = grant_page(store, cmd, page)
        elif cmd in ('status','export'):
            result = snapshot
        elif cmd == 'health':
            result = snapshot.get('health_this_process', {})
        elif cmd == 'config':
            result = asdict(cfg)
            result['source_types'] = list(cfg.source_types)
        else:
            result = {'daemon_version': VERSION, 'protocol_version': PROTOCOL}
        return {'version': PROTOCOL, 'ok': True, 'result': result}
    except Exception:
        return error('internal_error', 'control query failed')


def response_bytes(response):
    data = json.dumps(response, separators=(',', ':'), allow_nan=False).encode() + b'\n'
    if len(data) > MAX_RESPONSE:
        return json.dumps(error('internal_error', 'response exceeds limit'), separators=(',', ':')).encode() + b'\n'
    return data


@dataclass
class PeerState:
    deadline: float
    request: bytes = b''
    reply: bytes = b''


class ControlServer:
    def __init__(self, path, handler):
        self.path, self.handler = Path(path), handler
        self.selector = selectors.DefaultSelector()
        self.listener = None
        self.identity = None
        self.peers = {}

    def __enter__(self):
        try:
            parent = self.path.parent.lstat()
            if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) != 0o700:
                raise ValueError('control socket parent must be a private daemon-owned directory (0700)')
            self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.listener.setblocking(False)
            self.listener.bind(str(self.path))  # never unlink an existing path
            bound = self.path.lstat()
            self.identity = (bound.st_dev, bound.st_ino)
            self.path.chmod(0o600)
            self.listener.listen(MAX_PEERS)
            self.selector.register(self.listener, selectors.EVENT_READ)
            return self
        except BaseException:
            self.close()
            raise

    def __exit__(self, *_):
        self.close()

    def drop(self, peer):
        self.peers.pop(peer, None)
        try:
            self.selector.unregister(peer)
        except KeyError:
            pass
        peer.close()

    def close(self):
        for peer in list(self.peers):
            self.drop(peer)
        if self.listener is not None:
            self.listener.close()
            self.listener = None
        self.selector.close()
        if self.identity is not None:
            try:
                info = self.path.lstat()
                if (info.st_dev, info.st_ino) == self.identity and stat.S_ISSOCK(info.st_mode):
                    self.path.unlink()
            except FileNotFoundError:
                pass
            self.identity = None

    def accept(self):
        try:
            peer, _ = self.listener.accept()
        except BlockingIOError:
            return
        try:
            _, uid, _ = struct.unpack('3i', peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i')))
            if uid != os.geteuid() or len(self.peers) >= MAX_PEERS:
                peer.close()
                return
            peer.setblocking(False)
            self.peers[peer] = PeerState(time.monotonic()+PEER_SECONDS)
            self.selector.register(peer, selectors.EVENT_READ)
        except OSError:
            self.drop(peer)

    def poll(self):
        now = time.monotonic()
        for peer, state in list(self.peers.items()):
            if state.deadline <= now:
                self.drop(peer)
        for key, mask in self.selector.select(timeout=0):
            peer = key.fileobj
            if peer is self.listener:
                self.accept()
                continue
            state = self.peers.get(peer)
            if state is None:
                continue
            try:
                if mask & selectors.EVENT_READ:
                    chunk = peer.recv(MAX_REQUEST+1-len(state.request))
                    state.request += chunk
                    if not chunk or b'\n' in state.request or len(state.request) > MAX_REQUEST:
                        state.reply = response_bytes(self.handler(state.request))
                        self.selector.modify(peer, selectors.EVENT_WRITE)
                elif mask & selectors.EVENT_WRITE:
                    sent = peer.send(state.reply)
                    state.reply = state.reply[sent:]
                    if not state.reply:
                        self.drop(peer)
            except BlockingIOError:
                pass
            except OSError:
                self.drop(peer)
