#!/usr/bin/env python3
"""Loopback-only explorer and wallet for the ten-step PQ migration demo."""
import argparse
import json
import mimetypes
import os
from pathlib import Path
import queue
import re
import secrets
import shutil
import signal
import sys
import tempfile
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

sys.dont_write_bytecode = True
from chain import HERE, PQ, make_chain


class Demo:
    def __init__(self, args):
        self.args = args
        self.lock = threading.RLock()
        self.done = threading.Event()
        self.work = queue.Queue()
        self.chain = None
        self.state = {}
        self.reset()

    def reset(self):
        self.state = dict(phase='starting', progress='准备独立链和临时测试密钥', completed=0,
                          busy=True, error=None, chainId='', head=0, lib=0, producers=4, validators=1,
                          finality=None, blockSigning=None, pqEnabled=False, retired=False, account=None,
                          keys=[], greeting=None, blocks=[], events=[], token=secrets.token_urlsafe(32))
        self.work.put(('reset', {}))

    def update(self, **fields):
        with self.lock:
            self.state.update(fields)

    def progress(self, message):
        print(message, flush=True)
        self.update(progress=message)

    def event(self, event):
        with self.lock:
            self.state['events'] = [event, *self.state['events'][:199]]

    def get_state(self):
        with self.lock:
            return dict(self.state)

    def enqueue(self, operation, body, token):
        with self.lock:
            state = self.state
            if not secrets.compare_digest(token, state['token']):
                raise ValueError('请刷新页面后重试')
            if state['busy'] or self.done.is_set():
                raise ValueError('正在执行操作，请稍候')
            if operation == 'reset':
                self.reset()
                return
            if state['phase'] not in ('ready', 'complete'):
                raise ValueError('请重建本地链')
            if operation == 'step':
                step = body.get('step')
                if type(step) is not int or step != state['completed'] + 1 or step > 10:
                    raise ValueError('请按顺序操作')
            elif operation == 'hello':
                algorithm = body.get('algorithm')
                message = body.get('message')
                if algorithm not in ('K1', PQ) or state['completed'] < (2 if algorithm == 'K1' else 4):
                    raise ValueError('请先登记对应的密钥')
                if not isinstance(message, str) or not message.strip() or len(message) > 80 or len(message.encode()) > 256:
                    raise ValueError('请输入 1 至 80 个字符，最多 256 字节')
            else:
                raise ValueError('未知操作')
            self.update(phase='running', busy=True, progress='准备签名与链上验证', error=None)
            self.work.put((operation, body))

    def block(self, number):
        chain = self.chain
        if not chain or not self.state['head'] or number > self.state['head'] + 4 or number < 1:
            raise LookupError
        block = chain.snapshots.get(number) or chain.block_summary(number)
        for tx in block['transactionsList']:
            chain.index[tx['id']] = number
        return block

    def transaction(self, tx_id):
        chain = self.chain
        if not chain or tx_id not in chain.index:
            raise LookupError
        number = chain.index[tx_id]
        result = chain.rpc('chain/get_block', {'block_num_or_id': str(number)})
        for item in result['transactions']:
            tx = item['trx']
            if isinstance(tx, dict) and tx['id'] == tx_id:
                actions = [{'account': a['account'], 'name': a['name'], 'data': a['data'],
                            'authorization': [p['actor'] + '@' + p['permission'] for p in a['authorization']]}
                           for a in tx['transaction']['actions']]
                return {'id': tx_id, 'block': number, 'actions': actions, 'signatures': tx['signatures'],
                        'algorithms': [s.split('_', 2)[1] for s in tx['signatures']]}
        raise LookupError

    def refresh(self):
        chain = self.chain
        if not chain or not self.state['chainId']:
            return
        info = chain.rpc('chain/get_info')
        lib, head = info['last_irreversible_block_num'], info['head_block_num']
        if head == self.state['head'] and lib == self.state['lib']:
            return
        cached = {item['number']: item for item in self.state['blocks'] if item['number'] <= self.state['lib']}
        blocks = []
        for number in range(head, max(0, head - 12), -1):
            row = cached.get(number)
            if row is None:
                block = chain.block_summary(number)
                for tx in block['transactionsList']:
                    chain.index[tx['id']] = number
                row = {k: v for k, v in block.items() if k not in ('signature', 'transactionsList')}
            blocks.append(row)
        latest_qc = next((b['finality'] for b in blocks if b['finality']), None)
        with self.lock:
            if chain is self.chain and info['chain_id'] == self.state['chainId']:
                self.update(head=head, lib=lib, blocks=blocks, finality=latest_qc,
                            blockSigning=blocks[0]['algorithm'])

    def watch(self):
        errors = 0
        while not self.done.wait(0.65):
            try:
                self.refresh()
                errors = 0
            except Exception:
                if self.done.is_set():
                    return
                errors += 1
                chain = self.chain
                if errors == 1 and chain:
                    details = chain.redact(traceback.format_exc(limit=4))
                    print(details[-2500:], file=sys.stderr, flush=True)
                if errors >= 6 and not self.state['busy']:
                    self.update(phase='error', error='无法读取节点，请检查后台日志或重建本地链')

    def close_chain(self):
        chain, self.chain = self.chain, None
        if chain:
            print('正在关闭本次演示的节点和钱包', flush=True)
            if not chain.finish():
                raise RuntimeError('Temporary wallet cleanup failed')

    def run(self):
        monitor = threading.Thread(target=self.watch, daemon=True)
        monitor.start()
        try:
            while not self.done.is_set():
                try:
                    op, body = self.work.get(timeout=.5)
                except queue.Empty:
                    continue
                try:
                    if op == 'reset':
                        self.close_chain()
                        self.progress('创建全新本地链和临时测试钱包')
                        self.chain = make_chain(self.args, self)
                        self.chain.baseline()
                        self.refresh()
                    else:
                        self.chain.execute(body.get('step', 0) if op == 'step' else 0,
                                           body.get('algorithm'), body.get('message'))
                        self.refresh()
                    n = body['step'] if op == 'step' else self.state['completed']
                    self.update(completed=n, phase='complete' if n == 10 else 'ready', busy=False, progress='')
                except Exception:
                    if self.done.is_set():
                        break
                    details = traceback.format_exc()
                    if self.chain:
                        details = self.chain.redact(details)
                    print(details[-2500:], file=sys.stderr, flush=True)
                    self.update(busy=False, phase='error', error='本地操作未完成，请查看终端日志并重建测试网')
        finally:
            self.done.set()
            monitor.join(timeout=12)
            self.close_chain()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, body, code=200, kind='application/json'):
        if kind == 'application/json':
            body = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header('Content-Type', kind)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                         "object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (ConnectionError, BrokenPipeError):
            pass

    def local(self):
        host = self.headers.get('Host', '')
        port = self.server.server_port
        if host not in {f'127.0.0.1:{port}', f'localhost:{port}'}:
            return False
        return self.headers.get('Origin', 'http://' + host) == 'http://' + host

    def do_GET(self):
        if not self.local():
            return self.send({'error': 'Local requests only'}, 403)
        path = urlsplit(self.path).path
        app = self.server.app
        try:
            if path == '/api/state':
                return self.send(app.get_state())
            if re.fullmatch(r'/api/block/[0-9]{1,10}', path):
                return self.send(app.block(int(path.rsplit('/', 1)[1])))
            if re.fullmatch(r'/api/tx/[a-fA-F0-9]{64}', path):
                return self.send(app.transaction(path.rsplit('/', 1)[1].lower()))
            if path == '/':
                path = '/index.html'
            if re.fullmatch(r'/[A-Za-z0-9_-]+\.(?:html|js|css|svg|woff2|png|ico)', path):
                file = HERE / 'web' / path[1:]
                if file.is_file():
                    return self.send(file.read_bytes(), kind=mimetypes.guess_type(file)[0])
        except (LookupError, OSError, ValueError):
            pass
        self.send({'error': '未找到区块或交易。可先按区块高度查询。'}, 404)

    def do_POST(self):
        if not self.local() or self.headers.get_content_type() != 'application/json':
            return self.send({'error': 'Local JSON requests only'}, 403)
        if self.path not in ('/api/step', '/api/reset', '/api/hello'):
            return self.send({'error': 'No such operation'}, 404)
        try:
            size = int(self.headers.get('Content-Length', 0))
            if not 0 < size <= 4096:
                raise ValueError('请求长度不正确')
            data = json.loads(self.rfile.read(size))
            if not isinstance(data, dict):
                raise ValueError('需要 JSON 对象')
            self.server.app.enqueue(self.path[5:], data, self.headers.get('X-Demo-Token', ''))
            self.send({'ok': True}, 202)
        except (ValueError, TypeError) as error:
            self.send({'error': str(error)[:128]}, 400)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=os.getenv('ANTELOPE_REPOS_ROOT') or HERE.parent.parent,
                        help='Parent directory for sibling repositories (ANTELOPE_REPOS_ROOT)')
    parser.add_argument('--source', type=Path, default=os.getenv('SPRING_SOURCE') or None,
                        help='Spring source checkout (SPRING_SOURCE)')
    parser.add_argument('--build', type=Path, default=os.getenv('SPRING_BUILD') or None,
                        help='Spring build directory (SPRING_BUILD)')
    parser.add_argument('--wharfkit', type=Path, default=os.getenv('WHARFKIT_ROOT') or None,
                        help='Built WharfKit checkout (WHARFKIT_ROOT)')
    parser.add_argument('--contracts-build', type=Path, default=os.getenv('SYSTEM_CONTRACTS_BUILD') or None,
                        help='Optional system-contracts build with both test BIOS variants (SYSTEM_CONTRACTS_BUILD)')
    parser.add_argument('--port', type=int, default=8787)
    args = parser.parse_args()
    if not __debug__:
        parser.error('Python assertions must be enabled')
    args.root = args.root.expanduser().resolve()
    args.source = (args.source or args.root / 'spring').expanduser().resolve()
    args.build = (args.build or args.source / 'build').expanduser().resolve()
    args.wharfkit = (args.wharfkit or args.root / 'wharfkit').expanduser().resolve()
    if args.contracts_build:
        args.contracts_build = args.contracts_build.expanduser().resolve()
    args.node = shutil.which('node')
    args.legacy_keosd = None
    args.contract = None  # The demo deploys hello instead of the pqcheck test contract.
    if not args.node:
        parser.error('Node.js is required')
    for binary in ('nodeos', 'cleos', 'keosd', 'spring-util'):
        file = args.build / 'programs' / binary / binary
        if not file.is_file() or not os.access(file, os.X_OK):
            parser.error('Missing executable ' + str(file) + '. Specify --build or SPRING_BUILD.')
    for package in ('antelope', 'session', 'wallet-plugin-privatekey'):
        file = args.wharfkit / 'packages' / package / 'lib' / (package + '.js')
        if not file.is_file():
            parser.error('Missing ' + str(file) + '. Build the WharfKit packages first.')
    for name in ('hello.wasm', 'hello.abi'):
        file = HERE / 'contract' / name
        if not file.is_file():
            parser.error('Missing ' + str(file) + '. Run demo/contract/build.sh first.')
    temp = Path(tempfile.gettempdir())
    if shutil.disk_usage(temp).free < 21 * 1024**3:
        parser.error(f'This node configuration needs at least 21 GiB free in {temp}. Set TMPDIR to change it.')
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='pq-web-', dir=temp) as directory:
        args.output = Path(directory)
        app = Demo(args)
        with ThreadingHTTPServer(('127.0.0.1', args.port), Handler) as server:
            server.app = app
            def shutdown(*_):
                app.done.set()
            signal.signal(signal.SIGTERM, shutdown)
            signal.signal(signal.SIGINT, shutdown)
            server.timeout = .25
            print(f'http://127.0.0.1:{server.server_port}/', flush=True)
            thread = threading.Thread(target=app.run)
            thread.start()
            while not app.done.is_set():
                server.handle_request()
            thread.join()


if __name__ == '__main__':
    main()
