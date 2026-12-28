"""Real-node checks keeping new PQ private keys out of producer/P2P use."""
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import time


PRODUCER_ERROR = 'ML-DSA-87 keys are not supported for block production'
PEER_ERROR = 'ML-DSA-87 keys are not supported for P2P authentication'
HANDSHAKE_ERROR = 'Handshake message validation: ML-DSA-87 authentication is not supported'
BASE58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'


def _free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def _typed_bytes(value, kind):
    if value.startswith('EOS'):
        assert kind == 'public'
        encoded, size, tag = value[3:], 33, 0
    else:
        prefix, algorithm, encoded = value.split('_', 2)
        assert prefix == ('PUB' if kind == 'public' else 'SIG')
        tag = {'K1': 0, 'R1': 1, 'MLDSA87': 3}[algorithm]
        size = (2592 if kind == 'public' else 7219) if tag == 3 else (33 if kind == 'public' else 65)
    number = 0
    for char in encoded:
        number = number * 58 + BASE58.index(char)
    data = b'\0' * (len(encoded) - len(encoded.lstrip('1')))
    data += number.to_bytes((number.bit_length() + 7) // 8, 'big')
    assert len(data) == size + 4, 'Unexpected encoded public key/signature size'
    # Inputs come from cleos. FC/CLI tests cover the text checksum; this helper
    # reconstructs the binary payload without requiring optional hashlib hashes.
    return bytes([tag]) + data[:-4]


def _varuint(number):
    data = bytearray()
    while number >= 128:
        data.append((number & 127) | 128)
        number >>= 7
    data.append(number)
    return bytes(data)


def _string(value):
    data = value.encode()
    return _varuint(len(data)) + data


def _handshake(test, public_bytes, signature_bytes, generation, node_id, address):
    now = time.time_ns()
    token = hashlib.sha256(struct.pack('<q', now)).digest() if signature_bytes[0] == 3 else bytes(32)
    return (b'\0' + struct.pack('<H', 0x04b5 + 10) + bytes.fromhex(test.chain_id) + node_id
            + public_bytes + struct.pack('<q', now) + token + signature_bytes + _string(address)
            + struct.pack('<I', 0) + bytes(32) + struct.pack('<I', 0) + bytes(32)
            + _string('linux') + _string('pq-cleos-scope-check') + struct.pack('<h', generation))


def _send(sock, payload):
    sock.sendall(struct.pack('<I', len(payload)) + payload)


def _read_until(sock, predicate, timeout=5):
    deadline = time.monotonic() + timeout
    frames = []
    buffer = bytearray()
    closed = False
    while time.monotonic() < deadline:
        sock.settimeout(max(0.01, deadline - time.monotonic()))
        try:
            chunk = sock.recv(65536)
        except (socket.timeout, ConnectionResetError):
            break
        if not chunk:
            closed = True
            break
        buffer.extend(chunk)
        while len(buffer) >= 4:
            length = struct.unpack_from('<I', buffer)[0]
            assert 0 < length <= 16 * 1024 * 1024, 'Unexpected P2P frame length'
            if len(buffer) < length + 4:
                break
            frame = bytes(buffer[4:length + 4])
            del buffer[:length + 4]
            frames.append(frame)
            if predicate(frame):
                return frames, closed
    return frames, closed


def _legacy_connection(test, sock, public_bytes, node_id, address):
    # The normal test node uses allowed-connection=any. This exercises legacy
    # handshake compatibility, not a proof of K1-authenticated peer admission.
    _send(sock, _handshake(test, public_bytes, bytes(66), 1, node_id, address))
    ping_time = time.time_ns()
    _send(sock, b'\3' + struct.pack('<qqqq', 0, 0, ping_time, 0))
    frames, closed = _read_until(sock, lambda frame: frame[0] == 2 or
                                (frame[0] == 3 and len(frame) == 33 and
                                 struct.unpack_from('<q', frame, 1)[0] == ping_time))
    accepted = not closed and not any(frame[0] == 2 for frame in frames) and any(
        frame[0] == 3 and len(frame) == 33 and struct.unpack_from('<q', frame, 1)[0] == ping_time
        for frame in frames)
    return accepted, [frame[0] for frame in frames]


def _config_checks(test, bootstrap_private, bootstrap_public, pq_private, pq_public):
    cases = [
        ('producer-key', ['signature-provider = ' + pq_public + '=KEY:' + pq_private], PRODUCER_ERROR),
        ('producer-keosd', ['signature-provider = ' + pq_public +
                            '=KEOSD:http://127.0.0.1:1/v1/wallet/sign_digest'], PRODUCER_ERROR),
        ('peer-public', ['peer-key = ' + json.dumps(pq_public)], PEER_ERROR),
        ('peer-private-public-side', ['peer-private-key = ' + json.dumps([pq_public, bootstrap_private])], PEER_ERROR),
        ('peer-private-secret-side', ['peer-private-key = ' + json.dumps([bootstrap_public, pq_private])], PEER_ERROR),
    ]
    root = test.private / 'scope-configs'
    root.mkdir(mode=0o700)
    for name, settings, expected in cases:
        directory = root / name
        directory.mkdir(mode=0o700)
        config = directory / 'config.ini'
        config.write_text('signature-provider = ' + bootstrap_public + '=KEY:' + bootstrap_private + '\n'
                          + '\n'.join(settings) + '\n')
        config.chmod(0o600)
        command = [str(test.args.build / 'programs/nodeos/nodeos'), '--config-dir', str(directory),
                   '--data-dir', str(directory / 'data'), '--genesis-json', str(test.run / 'genesis.json'),
                   '--http-server-address', '127.0.0.1:' + str(_free_port()),
                   '--p2p-listen-endpoint', '127.0.0.1:' + str(_free_port()),
                   '--plugin', 'eosio::producer_plugin', '--plugin', 'eosio::net_plugin',
                   '--wasm-runtime', 'eos-vm', '--chain-state-db-size-mb', '64',
                   '--chain-state-db-guard-size-mb', '8']
        process = subprocess.Popen(command, cwd=directory, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, text=True)
        timed_out = False
        try:
            output, _ = process.communicate(timeout=20)
        except subprocess.TimeoutExpired:
            timed_out = True
            process.send_signal(signal.SIGINT)
            try:
                output, _ = process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                output, _ = process.communicate()
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
        test.save('scope-config-' + name + '.json', {
            'command': command, 'exit_code': process.returncode, 'timed_out': timed_out,
            'expected_error': expected, 'output': test.redact(output)})
        test.check('scope ' + name + ': rejects unsupported key configuration',
                   not timed_out and process.returncode != 0 and expected in output,
                   exit_code=process.returncode)
        test.check('scope ' + name + ': private keys absent from raw diagnostics',
                   bootstrap_private not in output and pq_private not in output)


def _handshake_checks(test, bootstrap_public, pq_public, pq_signature):
    legacy_key = _typed_bytes(bootstrap_public, 'public')
    pq_key = _typed_bytes(pq_public, 'public')
    pq_sig = _typed_bytes(pq_signature, 'signature')
    node_log = Path(test.processes['nodeos'][1].name)

    with socket.create_connection(('127.0.0.1', test.peer_port), timeout=5) as sock:
        node_id = os.urandom(32)
        address = '127.0.0.1:' + str(sock.getsockname()[1])
        accepted, messages = _legacy_connection(test, sock, legacy_key, node_id, address)
        test.save('scope-handshake-legacy.json', {'allowed_connections': 'any', 'messages': messages})
        test.check('scope legacy K1 handshake format remains accepted under any mode', accepted)

    for generation in (1, 2):
        for kind, key, signature in (('public-key', pq_key, bytes(66)), ('signature', legacy_key, pq_sig)):
            name = kind + '-generation-' + str(generation)
            with socket.create_connection(('127.0.0.1', test.peer_port), timeout=5) as sock:
                node_id = os.urandom(32)
                address = '127.0.0.1:' + str(sock.getsockname()[1])
                if generation == 2:
                    accepted, _ = _legacy_connection(test, sock, legacy_key, node_id, address)
                    test.check('scope ' + name + ': legacy session established first', accepted)
                offset = node_log.stat().st_size
                _send(sock, _handshake(test, key, signature, generation, node_id, address))
                frames, closed = _read_until(sock, lambda frame: frame[0] == 2)
            reasons = [struct.unpack_from('<i', frame, 1)[0] for frame in frames
                       if frame[0] == 2 and len(frame) == 37]
            deadline = time.monotonic() + 2
            output = ''
            while time.monotonic() < deadline:
                with node_log.open('rb') as stream:
                    stream.seek(offset)
                    output = stream.read().decode(errors='replace')
                if HANDSHAKE_ERROR in output:
                    break
                time.sleep(0.05)
            test.save('scope-handshake-' + name + '.json', {
                'generation': generation, 'pq_field': kind, 'messages': [frame[0] for frame in frames],
                'go_away_reasons': reasons, 'socket_closed_while_reading': closed,
                'expected_error': HANDSHAKE_ERROR, 'node_log_excerpt': test.redact(output)})
            test.check('scope ' + name + ': PQ handshake rejected before cryptographic authentication',
                       10 in reasons and HANDSHAKE_ERROR in output)


def run_scope_checks(test, bootstrap_private, bootstrap_public, pq_private, pq_public, pq_signature):
    _config_checks(test, bootstrap_private, bootstrap_public, pq_private, pq_public)
    _handshake_checks(test, bootstrap_public, pq_public, pq_signature)
