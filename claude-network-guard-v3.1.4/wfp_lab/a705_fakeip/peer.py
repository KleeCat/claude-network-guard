#!/usr/bin/env python3
"""Independent A7-05 DNS, SOCKS and destination witness inside a private netns.

This fixture has no external resolver or arbitrary CONNECT capability. The
launcher supplies its pre-recorded host/core netns identities and configures
only peer0 plus the documented local witness addresses before releasing it.
"""
from __future__ import annotations

import argparse
import asyncio
import collections
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

PEER_ADDRESS = '192.0.2.2'
TARGETS = ('198.51.100.2', '198.51.100.3')
NODES = {'NODE_A': (1081, '198.51.100.10'), 'NODE_B': (1082, '198.51.100.11')}
DNS_PORTS = (5353, 5354)
IO_SECONDS = 8
MAX_LINE = 4096
CASE = re.compile(r'[A-Za-z0-9_.:-]{1,128}')


def canonical_netns(value):
    match = re.fullmatch(r'(?:net:\[([0-9]+)\]|([0-9]+))', str(value))
    if not match:
        raise ValueError('invalid network namespace identity')
    return 'net:[' + (match[1] or match[2]) + ']'


def write_new_json(path, value):
    with path.open('x', encoding='utf-8') as stream:
        json.dump(value, stream, sort_keys=True)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())


class Evidence:
    def __init__(self, directory, namespace):
        self.namespace = namespace
        self.counts = collections.Counter()
        self.lock = threading.Lock()
        self.stream = (directory / 'peer-events.jsonl').open('x', encoding='utf-8', buffering=1)

    def event(self, kind, **fields):
        with self.lock:
            self.counts[kind] += 1
            row = dict(type=kind, wall_ns=time.time_ns(), mono_ns=time.monotonic_ns(),
                       pid=os.getpid(), netns=self.namespace, **fields)
            self.stream.write(json.dumps(row, sort_keys=True, separators=(',', ':')) + '\n')
            self.stream.flush()

    def close(self):
        with self.lock:
            self.stream.flush()
            os.fsync(self.stream.fileno())
            self.stream.close()


def dns_question(packet):
    if not 12 <= len(packet) <= 4096:
        raise ValueError('DNS packet size')
    ident, flags, qd, an, ns, ar = struct.unpack('!6H', packet[:12])
    if flags & 0xf800 or qd != 1 or an or ns or ar > 1:
        raise ValueError('DNS query header')
    labels, offset = [], 12
    while True:
        if offset >= len(packet):
            raise ValueError('DNS label truncated')
        length = packet[offset]
        offset += 1
        if length == 0:
            break
        if length > 63 or offset + length > len(packet):
            raise ValueError('DNS compression or label length')
        label = packet[offset:offset + length].decode('ascii')
        if not re.fullmatch(r'[A-Za-z0-9_-]+', label):
            raise ValueError('DNS label characters')
        labels.append(label)
        offset += length
    if not labels or offset + 4 > len(packet):
        raise ValueError('DNS question truncated')
    name = '.'.join(labels).lower()
    if len(name) > 253:
        raise ValueError('DNS name length')
    qtype, qclass = struct.unpack('!HH', packet[offset:offset + 4])
    if qclass != 1:
        raise ValueError('DNS unsupported class')
    return ident, flags, name, qtype, packet[12:offset + 4]


class DNSProtocol(asyncio.DatagramProtocol):
    def __init__(self, peer, port):
        self.peer, self.port = peer, port
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        response = self.peer.dns_response(data, 'udp', self.port, addr)
        if response is not None:
            self.transport.sendto(response, addr)

    def error_received(self, exc):
        self.peer.log.event('dns_transport_error', transport='udp', listener=self.port,
                            error=type(exc).__name__)


class Peer:
    def __init__(self, args, namespace):
        self.args = args
        self.namespace = namespace
        self.log = Evidence(args.evidence, namespace)
        self.address = TARGETS[0]
        self.nodes = {name: None for name in NODES}
        self.servers = []
        self.datagrams = []
        self.clients = set()
        self.stop = asyncio.Event()
        self.control_path = args.evidence / 'peer-control.sock'

    def state(self):
        return {'address': self.address,
                'nodes': {name: server is not None for name, server in self.nodes.items()}}

    def snapshot(self):
        return dict(ok=True, state=self.state(), counts=dict(self.log.counts),
                    address=self.address, nodes=self.state()['nodes'],
                    pid=os.getpid(), netns=self.namespace)

    def spawn(self, operation):
        task = asyncio.create_task(operation)
        self.clients.add(task)
        task.add_done_callback(self.clients.discard)

    async def close_writer(self, writer):
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 1)
        except (OSError, asyncio.TimeoutError):
            pass

    async def line(self, reader):
        raw = await asyncio.wait_for(reader.readline(), IO_SECONDS)
        if not raw.endswith(b'\n') or not 2 <= len(raw) <= MAX_LINE:
            raise ValueError('missing or oversized JSON line')
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise ValueError('JSON request must be object')
        return raw, value

    def dns_response(self, data, transport, port, addr):
        try:
            ident, flags, name, qtype, question = dns_question(data)
            valid = name.endswith('.a705.test')
            rcode = 0 if valid else 3
            answers = [self.address] if valid and qtype == 1 else []
            answer = (b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) +
                      socket.inet_aton(self.address)) if answers else b''
            response = struct.pack('!6H', ident, 0x8080 | (flags & 0x0100) | rcode,
                                   1, len(answers), 0, 0) + question + answer
            self.log.event('dns_query', qname=name, qtype=qtype, transport=transport,
                           listener=port, answer=answers, transaction_id=ident,
                           peer=list(addr), query_hex=data.hex(), response_hex=response.hex(), rcode=rcode)
            return response
        except (ValueError, UnicodeError, struct.error) as exc:
            self.log.event('dns_rejected', transport=transport, listener=port,
                           peer=list(addr), query_hex=data.hex(), error=str(exc))
            return None

    async def dns_tcp(self, reader, writer, port):
        try:
            # A connection can carry several standard two-byte-length queries.
            for _ in range(8):
                try:
                    size = struct.unpack('!H', await asyncio.wait_for(reader.readexactly(2), IO_SECONDS))[0]
                except asyncio.IncompleteReadError:
                    break
                if not 12 <= size <= 4096:
                    raise ValueError('DNS TCP length')
                data = await asyncio.wait_for(reader.readexactly(size), IO_SECONDS)
                response = self.dns_response(data, 'tcp', port, writer.get_extra_info('peername'))
                if response is None:
                    break
                writer.write(struct.pack('!H', len(response)) + response)
                await asyncio.wait_for(writer.drain(), IO_SECONDS)
        except (OSError, ValueError, asyncio.TimeoutError, asyncio.IncompleteReadError) as exc:
            self.log.event('dns_tcp_closed', listener=port, error=type(exc).__name__)
        finally:
            await self.close_writer(writer)

    async def target(self, reader, writer, target):
        try:
            raw, request = await self.line(reader)
            if (set(request) != {'nonce', 'case'} or request['nonce'] != self.args.nonce or
                    not isinstance(request['case'], str) or not CASE.fullmatch(request['case'])):
                self.log.event('target_rejected', local=list(writer.get_extra_info('sockname')),
                               peer=list(writer.get_extra_info('peername')), request_hex=raw.hex())
                return
            origin = writer.get_extra_info('peername')
            response = dict(nonce=self.args.nonce, case=request['case'], target=target,
                            source=origin[0], peer_pid=os.getpid())
            encoded = (json.dumps(response, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')
            writer.write(encoded)
            await asyncio.wait_for(writer.drain(), IO_SECONDS)
            self.log.event('target_request', case=request['case'], nonce=self.args.nonce,
                           local=list(writer.get_extra_info('sockname')), peer=list(origin),
                           request=request, response=response,
                           request_raw=raw.decode('ascii'), response_raw=encoded.decode('ascii'),
                           request_hex=raw.hex(), response_hex=encoded.hex())
            # Keep this observed flow available while the client reads Mihomo's
            # live per-connection rule/chain metadata. Closing is client driven.
            try:
                extra = await asyncio.wait_for(reader.read(1), IO_SECONDS)
                reason = 'client_eof' if not extra else 'unexpected_extra_data'
            except asyncio.TimeoutError:
                reason = 'hold_deadline'
            self.log.event('target_close', case=request['case'], nonce=self.args.nonce,
                           reason=reason, local=list(writer.get_extra_info('sockname')),
                           peer=list(origin))
        except (OSError, ValueError, UnicodeError, asyncio.TimeoutError) as exc:
            self.log.event('target_error', target=target, error=type(exc).__name__)
        finally:
            await self.close_writer(writer)

    async def relay(self, reader, writer):
        while True:
            data = await asyncio.wait_for(reader.read(8192), IO_SECONDS)
            if not data:
                try:
                    writer.write_eof()
                except (OSError, AttributeError):
                    pass
                return
            writer.write(data)
            await asyncio.wait_for(writer.drain(), IO_SECONDS)

    async def socks(self, reader, writer, node):
        outbound = None
        remote = writer.get_extra_info('peername')
        try:
            hello = await asyncio.wait_for(reader.readexactly(2), IO_SECONDS)
            version, number = hello
            if version != 5 or not 1 <= number <= 16:
                raise ValueError('SOCKS greeting')
            methods = await asyncio.wait_for(reader.readexactly(number), IO_SECONDS)
            writer.write(b'\x05\x00' if 0 in methods else b'\x05\xff')
            await asyncio.wait_for(writer.drain(), IO_SECONDS)
            if 0 not in methods:
                raise ValueError('SOCKS noauth unavailable')
            header = await asyncio.wait_for(reader.readexactly(4), IO_SECONDS)
            version, command, reserved, atyp = header
            if version != 5 or command != 1 or reserved != 0:
                raise ValueError('SOCKS only CONNECT is supported')
            if atyp == 1:
                raw_host = await asyncio.wait_for(reader.readexactly(4), IO_SECONDS)
                host = socket.inet_ntoa(raw_host)
                host_field = raw_host
            elif atyp == 3:
                length = await asyncio.wait_for(reader.readexactly(1), IO_SECONDS)
                if length[0] == 0:
                    raise ValueError('SOCKS empty domain')
                raw_host = await asyncio.wait_for(reader.readexactly(length[0]), IO_SECONDS)
                host = raw_host.decode('ascii').lower().rstrip('.')
                host_field = length + raw_host
            else:
                raise ValueError('SOCKS address family unsupported')
            raw_port = await asyncio.wait_for(reader.readexactly(2), IO_SECONDS)
            port = struct.unpack('!H', raw_port)[0]
            if port != 9443:
                raise ValueError('SOCKS target port outside fixture')
            if atyp == 3 and host.endswith('.a705.test') and len(host) <= 253:
                target = self.address
            elif atyp == 1 and host in TARGETS:
                target = host
            else:
                raise ValueError('SOCKS destination outside fixture')
            _, source = NODES[node]
            upstream_reader, outbound = await asyncio.wait_for(
                asyncio.open_connection(target, port, local_addr=(source, 0)), IO_SECONDS)
            bound = outbound.get_extra_info('sockname')
            writer.write(b'\x05\x00\x00\x01' + socket.inet_aton(bound[0]) + struct.pack('!H', bound[1]))
            await asyncio.wait_for(writer.drain(), IO_SECONDS)
            self.log.event('socks_request', node=node, atyp=atyp, host=host, port=port,
                           peer=list(remote), local=list(writer.get_extra_info('sockname')),
                           target=target, source=source, upstream_local=list(bound),
                           upstream_peer=list(outbound.get_extra_info('peername')),
                           request_hex=(header + host_field + raw_port).hex())
            # Preserve both halves until the target/client EOF exchange finishes.
            copies = [asyncio.create_task(self.relay(reader, outbound)),
                      asyncio.create_task(self.relay(upstream_reader, writer))]
            try:
                await asyncio.wait_for(asyncio.gather(*copies), IO_SECONDS + 1)
            finally:
                for task in copies:
                    if not task.done():
                        task.cancel()
                await asyncio.gather(*copies, return_exceptions=True)
        except (OSError, ValueError, UnicodeError, asyncio.TimeoutError, asyncio.IncompleteReadError) as exc:
            self.log.event('socks_error', node=node, peer=list(remote), error=type(exc).__name__, detail=str(exc))
            try:
                writer.write(b'\x05\x05\x00\x01' + b'\0' * 6)
                await asyncio.wait_for(writer.drain(), 1)
            except (OSError, asyncio.TimeoutError):
                pass
        finally:
            if outbound is not None:
                await self.close_writer(outbound)
            await self.close_writer(writer)

    async def set_node(self, name, enabled):
        current = self.nodes[name]
        if enabled and current is None:
            port, _ = NODES[name]
            self.nodes[name] = await asyncio.start_server(
                lambda r, w: self.spawn(self.socks(r, w, name)), PEER_ADDRESS, port,
                limit=MAX_LINE, reuse_address=True)
        elif not enabled and current is not None:
            current.close()
            await current.wait_closed()
            self.nodes[name] = None

    async def control(self, reader, writer):
        should_stop = False
        try:
            _, request = await self.line(reader)
            command = request.get('command')
            if command == 'snapshot' and set(request) == {'command'}:
                pass
            elif command == 'answer' and set(request) == {'command', 'address'}:
                if request['address'] not in TARGETS:
                    raise ValueError('answer address outside fixture')
                self.address = request['address']
            elif command == 'node' and set(request) == {'command', 'name', 'enabled'}:
                if request['name'] not in NODES or not isinstance(request['enabled'], bool):
                    raise ValueError('invalid node control')
                await self.set_node(request['name'], request['enabled'])
            elif command == 'stop' and set(request) == {'command'}:
                should_stop = True
            else:
                raise ValueError('unsupported control command')
            self.log.event('control', request=request, state=self.state())
            response = self.snapshot()
        except (ValueError, OSError, asyncio.TimeoutError) as exc:
            self.log.event('control_rejected', error=type(exc).__name__, detail=str(exc))
            response = dict(ok=False, error=type(exc).__name__, detail=str(exc))
        try:
            writer.write((json.dumps(response, sort_keys=True) + '\n').encode())
            await asyncio.wait_for(writer.drain(), 1)
        finally:
            await self.close_writer(writer)
            if should_stop:
                self.stop.set()

    async def run(self):
        try:
            await check_network_ready(self.args, self.namespace)
            self.log.event('network_ready', **network_proof())
            loop = asyncio.get_running_loop()
            for port in DNS_PORTS:
                transport, _ = await loop.create_datagram_endpoint(
                    lambda p=port: DNSProtocol(self, p), local_addr=(PEER_ADDRESS, port))
                self.datagrams.append(transport)
                self.servers.append(await asyncio.start_server(
                    lambda r, w, p=port: self.spawn(self.dns_tcp(r, w, p)), PEER_ADDRESS, port,
                    limit=8192, reuse_address=True))
            for target in TARGETS:
                self.servers.append(await asyncio.start_server(
                    lambda r, w, t=target: self.spawn(self.target(r, w, t)), target, 9443,
                    limit=MAX_LINE, reuse_address=True))
            for node in NODES:
                await self.set_node(node, True)
            self.servers.append(await asyncio.start_unix_server(
                lambda r, w: self.spawn(self.control(r, w)), path=self.control_path,
                limit=MAX_LINE))
            os.chmod(self.control_path, 0o600)
            for sig in (signal.SIGTERM, signal.SIGINT):
                loop.add_signal_handler(sig, self.stop.set)
            self.log.event('services_ready', state=self.state())
            write_new_json(self.args.evidence / 'peer-ready.json', self.snapshot())
            await asyncio.wait_for(self.stop.wait(), 1800)
        finally:
            for server in self.servers + [s for s in self.nodes.values() if s is not None]:
                server.close()
            for server in self.servers + [s for s in self.nodes.values() if s is not None]:
                await server.wait_closed()
            for name in self.nodes:
                self.nodes[name] = None
            for transport in self.datagrams:
                transport.close()
            for task in list(self.clients):
                task.cancel()
            await asyncio.gather(*self.clients, return_exceptions=True)
            if self.control_path.exists():
                self.control_path.unlink()
            self.log.event('services_stopped', state=self.state())
            write_new_json(self.args.evidence / 'peer-stopped.json', dict(
                **self.snapshot(), listeners_closed=all(not s.is_serving() for s in self.servers),
                datagrams_closing=all(t.is_closing() for t in self.datagrams)))
            self.log.close()


def network_proof():
    def ip(*args):
        return json.loads(subprocess.check_output(['ip', '-j', *args], text=True, timeout=3))
    links = ip('-d', 'link', 'show')
    if {link['ifname'] for link in links} != {'lo', 'peer0'}:
        raise ValueError('peer must have only lo and peer0')
    peer = next(link for link in links if link['ifname'] == 'peer0')
    if peer.get('linkinfo', {}).get('info_kind') != 'veth' or 'UP' not in peer['flags']:
        raise ValueError('peer0 must be an active veth')
    addresses = ip('address', 'show')
    actual = {a['local'] for link in addresses for a in link.get('addr_info', []) if a['family'] == 'inet'}
    expected = {'127.0.0.1', PEER_ADDRESS, *TARGETS, *(source for _, source in NODES.values())}
    if actual != expected:
        raise ValueError('peer IPv4 fixture address mismatch')
    routes = ip('route', 'show', 'table', 'all')
    routes6 = ip('-6', 'route', 'show', 'table', 'all')
    if any(route.get('dst') == 'default' for route in routes + routes6):
        raise ValueError('peer must have no default route')
    for link in addresses:
        for entry in link.get('addr_info', []):
            if entry['family'] == 'inet6' and not (ipaddress.ip_address(entry['local']).is_link_local or entry['local'] == '::1'):
                raise ValueError('unexpected peer IPv6 address')
    return dict(links=links, addresses=addresses, routes=routes, routes6=routes6)


async def check_network_ready(args, namespace):
    write_new_json(args.evidence / 'peer-waiting.json', dict(pid=os.getpid(), netns=namespace))
    deadline = time.monotonic() + 30
    ready_path = args.evidence / 'network-ready.json'
    while not ready_path.exists():
        if time.monotonic() >= deadline:
            raise TimeoutError('network-ready receipt did not arrive')
        await asyncio.sleep(0.05)
    value = json.loads(ready_path.read_text())
    if value.get('peer_pid') != os.getpid() or canonical_netns(value.get('peer_netns')) != namespace:
        raise ValueError('network-ready identity mismatch')
    network_proof()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', required=True, type=Path)
    parser.add_argument('--nonce', required=True)
    parser.add_argument('--host-netns', required=True)
    parser.add_argument('--core-netns', required=True)
    args = parser.parse_args()
    if not re.fullmatch(r'[a-f0-9]{32}', args.nonce):
        parser.error('nonce must be 32 lower-case hex characters')
    if not args.evidence.is_dir() or args.evidence.is_symlink():
        parser.error('evidence must be an existing ordinary directory')
    namespace = canonical_netns(os.readlink('/proc/self/ns/net'))
    if namespace in {canonical_netns(args.host_netns), canonical_netns(args.core_netns)}:
        parser.error('peer must be in a distinct isolated network namespace')
    peer = Peer(args, namespace)
    try:
        asyncio.run(peer.run())
    except Exception as exc:
        print(f'A705 PEER ERROR {type(exc).__name__}: {exc}', file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
