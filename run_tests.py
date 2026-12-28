#!/usr/bin/env python3
"""Exercise a real, isolated nodeos process over loopback HTTP, without chain test fixtures."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import struct
import subprocess
import time
import traceback
import urllib.error
import urllib.request


def varuint(value):
    result = bytearray()
    while value >= 128:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def name(value):
    alphabet = ".12345abcdefghijklmnopqrstuvwxyz"
    assert len(value) <= 13
    result = 0
    for index in range(13):
        digit = alphabet.index(value[index]) if index < len(value) else 0
        if index == 12:
            assert digit < 16
            result = (result << 4) | digit
        else:
            result = (result << 5) | digit
    return struct.pack("<Q", result)


def authority(key):
    return struct.pack("<I", 1) + varuint(1) + bytes.fromhex(key) + struct.pack("<H", 1) + b"\0\0"


def updateauth(account, permission, key):
    return name(account) + name(permission) + name("owner" if permission == "active" else "active") + authority(key)


def newaccount(account, owner, active):
    return name("eosio") + name(account) + authority(owner) + authority(active)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Integration:
    def __init__(self, args):
        self.args = args
        self.root = Path(__file__).resolve().parent
        manifest = json.loads((self.root / "build/manifest.json").read_text())
        assert manifest["source_sha256"] == hashlib.sha256((self.root / "sign_fixture.cpp").read_bytes()).hexdigest(), "Rebuild signing fixture"
        assert manifest["binary_sha256"] == hashlib.sha256((self.root / "build/sign_fixture").read_bytes()).hexdigest(), "Signing fixture binary changed"
        self.run = self.root / "runs" / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        self.run.mkdir(parents=True)
        for directory in ("config", "data", "rpc", "snapshots"):
            (self.run / directory).mkdir()
        cleos = args.spring_build / "programs/cleos/cleos"
        generated = subprocess.run([str(cleos), "--no-auto-keosd", "create", "key", "--to-console"],
                                   capture_output=True, text=True, timeout=15, check=True)
        self.producer_key = re.search(r"Private key: (\S+)", generated.stdout).group(1)
        self.fixture_seed = secrets.token_hex(32)
        self.port = free_port()
        self.peer_port = free_port()
        while self.peer_port == self.port:
            self.peer_port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.node = None
        self.node_log = None
        self.sequence = 0
        self.nonce = 0
        self.accepted = []
        self.rejected = set()
        self.result = {"started_at": datetime.now(timezone.utc).isoformat(), "run_directory": str(self.run),
                       "rpc_url": self.url, "cases": [], "node_commands": [], "node_exit_codes": [],
                       "framework": "Python standard library, HTTP RPC, standalone FC/BoringSSL signing fixture"}
        self.fixture = self.sign("00" * 32)
        self.second_fixture = self.sign("00" * 32, 1)
        self.data_directory = self.run / "data"
        self.save("public-fixture.json", {key: value for key, value in self.fixture.items() if "public" in key})

    def save(self, filename, data):
        (self.run / filename).write_text(json.dumps(data, indent=2) + "\n")

    def sign(self, digest, key_index=0):
        output = subprocess.check_output([str(self.root / "build/sign_fixture"), digest, str(key_index)],
                                         input=self.producer_key + "\n" + self.fixture_seed + "\n", text=True, timeout=15)
        return json.loads(output)

    def rpc(self, route, payload=None, allow_error=False):
        self.sequence += 1
        record = {"route": route, "request": {} if payload is None else payload}
        request = urllib.request.Request(self.url + route, data=json.dumps(record["request"]).encode(),
                                         headers={"Content-Type": "application/json"}, method="POST")
        start = time.monotonic()
        try:
            with self.http.open(request, timeout=10) as response:
                record["http_status"] = response.status
                record["response"] = json.load(response)
        except urllib.error.HTTPError as error:
            record["http_status"] = error.code
            record["response"] = json.loads(error.read())
        except urllib.error.URLError as error:
            record["transport_error"] = str(error)
            raise
        finally:
            record["elapsed_ms"] = round((time.monotonic() - start) * 1000, 3)
            self.save(f"rpc/{self.sequence:04d}.json", record)
        if not allow_error:
            assert 200 <= record["http_status"] < 300, record
        return record

    def chain(self, endpoint, payload=None):
        return self.rpc("/v1/chain/" + endpoint, payload)["response"]

    def wait(self, condition, timeout=45):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            assert self.node.poll() is None, "nodeos exited; inspect node log"
            try:
                value = condition()
                if value:
                    return value
            except urllib.error.URLError:
                pass
            time.sleep(0.15)
        raise AssertionError("Timed out waiting for node condition")

    def check(self, label, condition, **details):
        self.result["cases"].append({"name": label, "passed": bool(condition), **details})
        self.save("results.json", self.result)
        print(("PASS " if condition else "FAIL ") + label, flush=True)
        assert condition, (label, details)

    def start(self, replay=False, restart=False, snapshot=None):
        binary = self.args.spring_build / "programs/nodeos/nodeos"
        if snapshot:
            self.data_directory = self.run / "snapshot-data"
        command = [str(binary), "--data-dir", str(self.data_directory), "--config-dir", str(self.run / "config"),
                   "--http-server-address", f"127.0.0.1:{self.port}",
                   "--p2p-listen-endpoint", f"127.0.0.1:{self.peer_port}",
                   "--plugin", "eosio::chain_api_plugin", "--plugin", "eosio::producer_api_plugin",
                   "--plugin", "eosio::producer_plugin", "--plugin", "eosio::net_plugin",
                   "--producer-name", "eosio", "--enable-stale-production", "--wasm-runtime", "eos-vm",
                   "--chain-state-db-size-mb", "256", "--chain-state-db-guard-size-mb", "16",
                   "--read-mode", "speculative", "--validation-mode", "full",
                   "--verbose-http-errors", "--http-max-response-time-ms", "1000",
                   "--snapshots-dir", str(self.run / "snapshots")]
        if replay:
            command.extend(["--replay-blockchain", "--disable-replay-opts"])
        elif snapshot:
            command.extend(["--snapshot", str(snapshot)])
        elif not restart:
            # Omitted configuration fields retain Spring's default genesis values.
            self.save("genesis.json", {"initial_timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"),
                                       "initial_key": self.fixture["k1_public"]})
            command.extend(["--genesis-json", str(self.run / "genesis.json")])
        self.result["node_commands"].append(command)
        mode = "replay" if replay else "snapshot" if snapshot else "restart" if restart else "initial"
        filename = f"nodeos-{len(self.result['node_commands'])}-{mode}.log"
        self.node_log = (self.run / filename).open("w")
        self.node = subprocess.Popen(command, cwd=self.run, stdout=self.node_log, stderr=subprocess.STDOUT)
        self.wait(lambda: self.chain("get_info"))

    def stop(self):
        if self.node is None:
            return
        if self.node.poll() is None:
            self.node.send_signal(signal.SIGINT)
            try:
                self.node.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self.node.terminate()
                try:
                    self.node.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.node.kill()
                    self.node.wait()
        self.result["node_exit_codes"].append(self.node.returncode)
        self.node_log.close()
        log = Path(self.node_log.name)
        text = log.read_text(errors="replace")
        if self.producer_key in text:
            log.write_text(text.replace(self.producer_key, "[REDACTED]"))
        self.node = None

    def transaction(self, action_name, data, actor="pqtestacct", key_index=0):
        info = self.chain("get_info")
        self.nonce += 1
        block_id = bytes.fromhex(info["head_block_id"])
        timestamp = datetime.fromisoformat(info["head_block_time"]).replace(tzinfo=timezone.utc)
        expiration = int(timestamp.timestamp()) + 120 + self.nonce
        header = struct.pack("<IHI", expiration, info["head_block_num"] & 65535,
                             struct.unpack("<I", block_id[8:12])[0]) + b"\0\0\0"
        action = name("eosio") + name(action_name) + varuint(1) + name(actor) + name("active") + varuint(len(data)) + data
        raw = header + b"\0" + varuint(1) + action + b"\0"
        digest = hashlib.sha256(bytes.fromhex(info["chain_id"]) + raw + bytes(32)).hexdigest()
        self.last_transaction_json = {
            "expiration": datetime.fromtimestamp(expiration, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"),
            "ref_block_num": info["head_block_num"] & 65535, "ref_block_prefix": struct.unpack("<I", block_id[8:12])[0],
            "max_net_usage_words": 0, "max_cpu_usage_ms": 0, "delay_sec": 0, "context_free_actions": [],
            "actions": [{"account": "eosio", "name": action_name,
                         "authorization": [{"actor": actor, "permission": "active"}], "data": data.hex()}],
            "transaction_extensions": []}
        return raw, self.sign(digest, key_index)

    def submit(self, raw, signatures, endpoint="push_transaction"):
        payload = {"signatures": signatures, "compression": 0, "packed_context_free_data": "", "packed_trx": raw.hex()}
        if endpoint == "send_transaction2":
            payload = {"transaction": payload, "return_failure_trace": False, "retry_trx": False}
        return self.rpc("/v1/chain/" + endpoint, payload, allow_error=True)

    def execute(self, label, action, data, actor="pqtestacct", signer="k1_signature", endpoint="push_transaction", key_index=0):
        raw, signed = self.transaction(action, data, actor, key_index)
        record = self.submit(raw, [signed[signer]], endpoint)
        body = record["response"]
        transaction_id = hashlib.sha256(raw).hexdigest()
        passed = 200 <= record["http_status"] < 300 and body.get("transaction_id") == transaction_id
        passed = passed and body.get("processed", {}).get("receipt", {}).get("status") == "executed"
        self.check(label, passed, transaction_id=transaction_id, rpc_record=self.sequence,
                   http_status=record["http_status"], error=body.get("error"))
        block_num = body["processed"]["block_num"]
        self.wait(lambda: self.chain("get_info")["head_block_num"] >= block_num)
        block = self.chain("get_block", {"block_num_or_id": str(block_num)})
        ids = [item["trx"] if isinstance(item["trx"], str) else item["trx"]["id"] for item in block["transactions"]]
        self.check(label + ": included in block", transaction_id in ids, block_num=block_num, block_id=block["id"])
        if signer == "pq_signature":
            included = next(item["trx"] for item in block["transactions"]
                            if isinstance(item["trx"], dict) and item["trx"]["id"] == transaction_id)
            self.check(label + ": exactly one PQ signature in block", included["signatures"] == [signed[signer]])
            self.check(label + ": producer signature remains K1", block["producer_signature"].startswith("SIG_K1_"))
        self.accepted.append({"id": transaction_id, "block_num": block_num, "block_id": block["id"], "signer": signer,
                              "key_index": key_index, "endpoint": endpoint})

    def reject(self, label, raw, signatures, expected=None, message=None, endpoint="push_transaction"):
        record = self.submit(raw, signatures, endpoint)
        body = record["response"]
        error = body.get("error", {})
        passed = record["http_status"] >= 400 and bool(error.get("name"))
        if expected:
            passed = passed and error.get("name") == expected
        if message:
            passed = passed and message in json.dumps(error)
        self.check(label, passed, error_name=error.get("name"), error_code=error.get("code"),
                   http_status=record["http_status"], rpc_record=self.sequence)
        self.rejected.add(hashlib.sha256(raw).hexdigest())

    def permission_checks(self, phase):
        before = self.chain("get_account", {"account_name": "pqtestacct"})["permissions"]
        for permission in ("active", "pqcustom"):
            raw, signed = self.transaction("updateauth", updateauth("pqtestacct", permission, self.fixture["pq_public_raw"]))
            self.reject(f"{phase}: PQ {permission} permission rejected", raw, [signed["k1_signature"]], "unactivated_key_type")
        raw, signed = self.transaction("newaccount", newaccount("pqnewacct", self.fixture["k1_public_raw"], self.fixture["pq_public_raw"]), "eosio")
        self.reject(f"{phase}: PQ account creation rejected", raw, [signed["k1_signature"]], "unactivated_key_type")
        missing = self.rpc("/v1/chain/get_account", {"account_name": "pqnewacct"}, allow_error=True)
        self.check(f"{phase}: rejected account absent", missing["http_status"] >= 400)
        after = self.chain("get_account", {"account_name": "pqtestacct"})["permissions"]
        self.check(f"{phase}: original permissions unchanged", before == after)

    def signature_checks(self, phase):
        data = updateauth("pqtestacct", "active", self.fixture["k1_public_raw"])
        raw, signed = self.transaction("updateauth", data)
        self.reject(f"{phase}: valid PQ signature requires activation", raw, [signed["pq_signature"]], "unactivated_signature_type")
        self.reject(f"{phase}: altered PQ signature rejected", raw, [signed["pq_invalid_signature"]], message="Invalid ML-DSA-87 signature")
        self.reject(f"{phase}: wrong context rejected", raw, [signed["pq_wrong_context_signature"]], message="Invalid ML-DSA-87 signature")
        # Keep this rejected transaction ID separate from later successful probes.
        tampered = struct.pack("<I", struct.unpack("<I", raw[:4])[0] + 100) + raw[4:]
        self.reject(f"{phase}: transaction mutation rejected", tampered, [signed["pq_signature"]], message="Invalid ML-DSA-87 signature")
        self.reject(f"{phase}: K1 plus valid unused PQ rejected", raw, [signed["k1_signature"], signed["pq_signature"]], "unactivated_signature_type")
        self.reject(f"{phase}: K1 does not bypass invalid PQ", raw, [signed["k1_signature"], signed["pq_invalid_signature"]], message="Invalid ML-DSA-87 signature")
        self.reject(f"{phase}: malformed PQ text rejected", raw, [signed["pq_signature"] + "0"], message="Invalid ML-DSA-87 signature text")
        for endpoint in ("send_transaction", "send_transaction2"):
            self.reject(f"{phase}: {endpoint} checks activation", raw, [signed["pq_signature"]], "unactivated_signature_type", endpoint=endpoint)
        self.execute(f"{phase}: old K1 still works after rejections", "updateauth", data)

    def activated(self):
        return {item["feature_digest"] for item in self.chain("get_activated_protocol_features", {"limit": 100})["activated_protocol_features"]}

    def activate_webauthn(self):
        features = self.rpc("/v1/producer/get_supported_protocol_features", {"exclude_disabled": False, "exclude_unactivatable": False})["response"]
        digests = {entry["value"]: feature["feature_digest"] for feature in features
                   for entry in feature["specification"] if entry["name"] == "builtin_feature_codename"}
        self.rpc("/v1/producer/schedule_protocol_feature_activations", {"protocol_features_to_activate": [digests["PREACTIVATE_FEATURE"]]})
        self.wait(lambda: digests["PREACTIVATE_FEATURE"] in self.activated())
        bios = self.args.spring_source / "libraries/testing/contracts/old_versions/v1.7.0-develop-preactivate_feature/eosio.bios/eosio.bios.wasm"
        wasm = bios.read_bytes()
        self.result["bios"] = {"path": str(bios), "sha256": hashlib.sha256(wasm).hexdigest()}
        self.execute("deploy existing preactivation BIOS", "setcode", name("eosio") + b"\0\0" + varuint(len(wasm)) + wasm, "eosio")
        self.execute("activate existing WEBAUTHN_KEY", "activate", bytes.fromhex(digests["WEBAUTHN_KEY"]), "eosio")
        self.wait(lambda: digests["WEBAUTHN_KEY"] in self.activated())
        self.check("only existing PREACTIVATE_FEATURE and WEBAUTHN_KEY activated",
                   self.activated() == {digests["PREACTIVATE_FEATURE"], digests["WEBAUTHN_KEY"]})
        self.result["activated_features"] = {key: digests[key] for key in ("PREACTIVATE_FEATURE", "WEBAUTHN_KEY")}

    def run_suite(self):
        self.start()
        initial = self.chain("get_info")
        self.result["initial_info"] = initial
        self.result["initial_consensus_parameters"] = self.chain("get_consensus_parameters")
        self.wait(lambda: self.chain("get_info")["head_block_num"] >= initial["head_block_num"] + 2)
        self.check("real node produces blocks", True, chain_id=initial["chain_id"])
        self.execute("create K1 account", "newaccount", newaccount("pqtestacct", self.fixture["k1_public_raw"], self.fixture["k1_public_raw"]), "eosio")
        self.execute("create R1 account", "newaccount", newaccount("pqrone", self.fixture["k1_public_raw"], self.fixture["r1_public_raw"]), "eosio")
        self.execute("old R1 transaction", "updateauth", updateauth("pqrone", "active", self.fixture["r1_public_raw"]), "pqrone", "r1_signature")
        action_json = {
            "account": "pqtestacct", "permission": "active", "parent": "owner", "auth": {
                "threshold": 1, "keys": [{"key": self.fixture["pq_public"], "weight": 1}], "accounts": [], "waits": []}}
        command = [str(self.args.spring_build / "programs/cleos/cleos"), "--url", self.url, "--no-auto-keosd",
                   "convert", "pack_action_data", "eosio", "updateauth", json.dumps(action_json)]
        converted = subprocess.run(command, cwd=self.run, text=True, capture_output=True, timeout=15)
        self.save("cleos-abi-conversion.json", {"command": command, "exit_code": converted.returncode,
                                               "stdout": converted.stdout, "stderr": converted.stderr})
        self.check("cleos parses PQ public key using the live chain ABI",
                   converted.returncode == 0 and converted.stdout.strip().strip('"') ==
                   updateauth("pqtestacct", "active", self.fixture["pq_public_raw"]).hex())
        self.check("no features activated at genesis", not self.activated())
        self.permission_checks("before WA")
        self.signature_checks("before WA")
        self.activate_webauthn()
        self.permission_checks("after WA")
        self.signature_checks("after WA")
        last_block = max(item["block_num"] for item in self.accepted)
        self.wait(lambda: self.chain("get_info")["last_irreversible_block_num"] >= last_block)
        final = self.chain("get_info")
        observed_ids = set()
        block_signatures = []
        for number in range(1, final["head_block_num"] + 1):
            block = self.chain("get_block", {"block_num_or_id": str(number)})
            block_signatures.append(block["producer_signature"].startswith("SIG_K1_"))
            observed_ids.update(item["trx"] if isinstance(item["trx"], str) else item["trx"]["id"] for item in block["transactions"])
        self.check("rejected transactions absent from produced blocks", not self.rejected.intersection(observed_ids), rejected_transaction_ids=sorted(self.rejected))
        self.check("all produced blocks retain K1 producer signatures", all(block_signatures))
        self.check("all accepted transactions irreversible", all(item["block_num"] <= final["last_irreversible_block_num"] for item in self.accepted))
        permissions = self.chain("get_account", {"account_name": "pqtestacct"})["permissions"]
        self.stop()
        self.check("initial node shuts down cleanly", self.result["node_exit_codes"][-1] == 0)
        self.start(replay=True)
        replay = self.chain("get_info")
        self.check("full block replay retains chain ID", replay["chain_id"] == initial["chain_id"])
        self.check("full block replay retains permissions", self.chain("get_account", {"account_name": "pqtestacct"})["permissions"] == permissions)
        self.check("full block replay retains activated features", set(self.result["activated_features"].values()) == self.activated())
        self.execute("K1 transaction after replay", "updateauth", updateauth("pqtestacct", "active", self.fixture["k1_public_raw"]))
        self.permission_checks("after replay")
        self.result["final_info"] = self.chain("get_info")
        self.result["accepted_transactions"] = self.accepted
        self.stop()
        self.check("replayed node shuts down cleanly", self.result["node_exit_codes"][-1] == 0)
        self.run_pq_suite()

    def pq_permission(self):
        permissions = self.chain("get_account", {"account_name": "pqtestacct"})["permissions"]
        return next(item["required_auth"] for item in permissions if item["perm_name"] == "active")

    def wait_irreversible(self):
        last = max(item["block_num"] for item in self.accepted)
        return self.wait(lambda: self.chain("get_info")["last_irreversible_block_num"] >= last)

    def run_pq_suite(self):
        self.start(restart=True)
        features = self.rpc("/v1/producer/get_supported_protocol_features", {
            "exclude_disabled": False, "exclude_unactivatable": False})["response"]
        pq_feature = next(feature["feature_digest"] for feature in features
                          if any(item["value"] == "MLDSA87_AUTH" for item in feature["specification"]))
        self.execute("activate MLDSA87_AUTH", "activate", bytes.fromhex(pq_feature), "eosio")
        self.wait(lambda: pq_feature in self.activated())
        self.result["activated_features"]["MLDSA87_AUTH"] = pq_feature
        self.check("only authorization feature added", self.activated() == set(self.result["activated_features"].values()))

        before = self.chain("get_account", {"account_name": "pqtestacct"})["ram_usage"]
        self.execute("register PQ active using K1", "updateauth", updateauth("pqtestacct", "active", self.fixture["pq_public_raw"]))
        account = self.chain("get_account", {"account_name": "pqtestacct"})
        self.check("PQ key RAM increase billed", account["ram_usage"] - before == 2561, before=before, after=account["ram_usage"])
        self.check("get_account returns PQ active", self.pq_permission()["keys"] == [{"key": self.fixture["pq_public"], "weight": 1}])

        data = updateauth("pqtestacct", "pqsuccess", self.fixture["pq_public_raw"])
        self.transaction("updateauth", data)
        required = self.chain("get_required_keys", {"transaction": self.last_transaction_json,
            "available_keys": [self.fixture["k1_public"], self.fixture["pq_public"], self.second_fixture["pq_public"]]})
        self.check("get_required_keys selects PQ only", required["required_keys"] == [self.fixture["pq_public"]])
        self.execute("first PQ-only transaction", "updateauth", data, signer="pq_signature")
        permissions = self.chain("get_account", {"account_name": "pqtestacct"})["permissions"]
        self.check("PQ-only transaction changes permission state", any(item["perm_name"] == "pqsuccess" for item in permissions))
        self.wait_irreversible()
        self.check("first PQ-only transaction is irreversible", True, info=self.chain("get_info"))

        raw, signed = self.transaction("updateauth", updateauth("pqtestacct", "pqnegative", self.fixture["pq_public_raw"]))
        other = self.sign(signed["digest"], 1)
        self.reject("wrong PQ key rejected", raw, [other["pq_signature"]], "unsatisfied_authorization")
        self.reject("former K1 active rejected", raw, [signed["k1_signature"]], "unsatisfied_authorization")
        self.reject("damaged PQ signature rejected after activation", raw, [signed["pq_invalid_signature"]], message="Invalid ML-DSA-87 signature")
        self.reject("wrong context rejected after activation", raw, [signed["pq_wrong_context_signature"]], message="Invalid ML-DSA-87 signature")
        tampered = struct.pack("<I", struct.unpack("<I", raw[:4])[0] + 100) + raw[4:]
        self.reject("modified PQ transaction rejected after activation", tampered, [signed["pq_signature"]], message="Invalid ML-DSA-87 signature")
        self.reject("duplicate PQ signer rejected", raw, [signed["pq_signature"], self.sign(signed["digest"])["pq_signature"]], "tx_duplicate_sig")
        self.reject("unused PQ signer rejected", raw, [signed["pq_signature"], other["pq_signature"]], "tx_irrelevant_sig")

        self.execute("create account with PQ owner and active", "newaccount",
                     newaccount("pqpure", self.fixture["pq_public_raw"], self.fixture["pq_public_raw"]), "eosio")
        self.execute("PQ send_transaction", "updateauth", updateauth("pqpure", "pqcustom", self.fixture["pq_public_raw"]),
                     "pqpure", "pq_signature", "send_transaction")
        self.execute("rotate PQ active", "updateauth", updateauth("pqtestacct", "active", self.second_fixture["pq_public_raw"]), signer="pq_signature")
        raw, signed = self.transaction("updateauth", updateauth("pqtestacct", "oldkey", self.fixture["pq_public_raw"]))
        self.reject("previous PQ key rejected after rotation", raw, [signed["pq_signature"]], "unsatisfied_authorization")
        self.execute("rotated PQ send_transaction2", "updateauth", updateauth("pqtestacct", "rotated", self.second_fixture["pq_public_raw"]),
                     signer="pq_signature", endpoint="send_transaction2", key_index=1)
        self.wait_irreversible()

        for mode in ("restart", "replay", "snapshot"):
            snapshot = None
            if mode == "snapshot":
                snapshot_info = self.rpc("/v1/producer/create_snapshot")["response"]
                self.result["snapshot"] = snapshot_info
                snapshot = Path(snapshot_info["snapshot_name"])
                self.check("snapshot file exists", snapshot.is_file())
            self.stop()
            self.check(mode + ": previous node shut down cleanly", self.result["node_exit_codes"][-1] == 0)
            self.start(replay=mode == "replay", restart=mode == "restart", snapshot=snapshot)
            info = self.chain("get_info")
            self.check(mode + ": chain ID preserved", info["chain_id"] == self.result["initial_info"]["chain_id"])
            self.check(mode + ": feature activation preserved", self.activated() == set(self.result["activated_features"].values()))
            self.check(mode + ": PQ authority preserved", self.pq_permission()["keys"] == [{"key": self.second_fixture["pq_public"], "weight": 1}])
            self.execute(mode + ": PQ-only transaction", "updateauth", updateauth("pqtestacct", "pq" + mode, self.second_fixture["pq_public_raw"]),
                         signer="pq_signature", key_index=1)
            self.wait_irreversible()

        self.result["final_info"] = self.chain("get_info")
        self.result["accepted_transactions"] = self.accepted
        self.check("all successful transactions are irreversible", all(item["block_num"] <= self.result["final_info"]["last_irreversible_block_num"] for item in self.accepted))
        self.stop()
        self.check("final snapshot node shuts down cleanly", self.result["node_exit_codes"][-1] == 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spring-source", type=Path, default=os.environ.get("SPRING_SOURCE"),
                        required=not os.environ.get("SPRING_SOURCE"))
    parser.add_argument("--spring-build", type=Path, default=os.environ.get("SPRING_BUILD"),
                        required=not os.environ.get("SPRING_BUILD"))
    args = parser.parse_args()
    if not __debug__:
        parser.error("Assertions must be enabled")
    os.umask(0o077)
    args.spring_build = args.spring_build.expanduser().resolve()
    args.spring_source = args.spring_source.expanduser().resolve()
    test = Integration(args)
    print("Run artifacts:", test.run, flush=True)
    config = test.run / "config/config.ini"
    try:
        config.write_text(f"signature-provider = {test.fixture['k1_public']}=KEY:{test.producer_key}\n")
        test.run_suite()
        test.result["status"] = "passed"
    except Exception as error:
        test.result["status"] = "failed"
        test.result["failure"] = str(error)
        traceback.print_exc()
    finally:
        config.unlink(missing_ok=True)
        test.stop()
        test.result["finished_at"] = datetime.now(timezone.utc).isoformat()
        test.result["binary_sha256"] = {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in
                                       (args.spring_build / "programs/nodeos/nodeos", test.root / "build/sign_fixture")}
        test.save("results.json", test.result)
    print("Result:", test.result["status"], "cases:", len(test.result["cases"]), flush=True)
    return 0 if test.result["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
