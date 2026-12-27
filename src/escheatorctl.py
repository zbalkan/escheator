#!/usr/bin/env python3
"""Local read-only Escheator administration."""
import argparse
import json
from pathlib import Path
import socket
import sys
import time

from control import DEFAULT_SOCKET, LISTS, MAX_REQUEST, MAX_RESPONSE, PROTOCOL, parse_json


def request(path, command, options=None):
    raw = json.dumps({'version': PROTOCOL, 'command': command, 'options': options or {}}, separators=(',', ':')).encode()+b'\n'
    if len(raw) > MAX_REQUEST:
        raise ValueError('request exceeds limit')
    deadline = time.monotonic()+15
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
        peer.settimeout(15)
        peer.connect(str(path))
        peer.settimeout(max(.001, deadline-time.monotonic()))
        peer.sendall(raw)
        data = bytearray()
        while b'\n' not in data:
            remaining = deadline-time.monotonic()
            if remaining <= 0:
                raise TimeoutError('control response deadline exceeded')
            peer.settimeout(remaining)
            chunk = peer.recv(min(65536, MAX_RESPONSE+1-len(data)))
            if not chunk:
                raise ValueError('incomplete control response')
            data.extend(chunk)
            if len(data) > MAX_RESPONSE:
                raise ValueError('response exceeds limit')
    if not data.endswith(b'\n') or b'\n' in data[:-1]:
        raise ValueError('invalid response frame')
    reply = parse_json(bytes(data))
    if not isinstance(reply, dict) or type(reply.get('version')) is not int or reply['version'] != PROTOCOL:
        raise ValueError('invalid response version')
    if reply.get('ok') is True and set(reply) == {'version','ok','result'}:
        return reply['result']
    if reply.get('ok') is False and set(reply) == {'version','ok','error'} and isinstance(reply['error'], dict):
        raise RuntimeError(str(reply['error'].get('code','control_error'))[:100])
    raise ValueError('invalid response')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--socket', type=Path, default=DEFAULT_SOCKET)
    sub = parser.add_subparsers(dest='command', required=True)
    for cmd in ('status','health','config','version','export',*LISTS):
        p = sub.add_parser(cmd)
        p.add_argument('--json', action='store_true', help='compact JSON rather than indented JSON')
        if cmd in LISTS:
            for key in ('source','target','class','permission'):
                p.add_argument('--'+key)
            p.add_argument('--limit', type=int)
            p.add_argument('--offset', type=int)
    args = vars(parser.parse_args(argv))
    path, command, compact = (args.pop(k) for k in ('socket','command','json'))
    try:
        result = request(path, command, {k:v for k,v in args.items() if v is not None})
        print(json.dumps(result, indent=None if compact else 2, sort_keys=True))
    except (OSError, ValueError, RuntimeError, RecursionError) as exc:
        print(f'escheatorctl: {str(exc)[:200]}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
