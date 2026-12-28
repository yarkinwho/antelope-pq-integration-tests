"""Check the Python test bootstrap against a live node's feature catalog."""
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(sys.argv[1]) / 'tests'))
from TestHarness.transactions import Transactions

features = json.loads(Path(sys.argv[2]).read_bytes())
lookup = {item['feature_digest']: next(spec['value'] for spec in item['specification']
                                       if spec['name'] == 'builtin_feature_codename') for item in features}
retired = {f"DISABLE_{name}_TRANSACTION_SIGNATURES" for name in
           ('K1', 'R1', 'WA', 'MLDSA87', 'MLDSA65', 'FALCON512', 'FALCON1024')}
assert set(lookup.values()).issuperset(retired)
class Fixture(Transactions):
    def __init__(self):
        pass

    def getSupportedProtocolFeatures(self):
        return {'payload': features}

groups = Fixture().getAllBuiltinFeatureDigestsToPreactivate()
active = {digest for digest, name in lookup.items() if name == 'PREACTIVATE_FEATURE'}
for group in groups:
    assert not active.intersection(group)
    for entry in features:
        if entry['feature_digest'] in group:
            assert set(entry['dependencies']).issubset(active)
    active.update(group)
assert set(lookup.values()) - {lookup[digest] for digest in active} == retired
print(len(features), 'features,', len(active), 'active by default including PREACTIVATE_FEATURE,', len(retired), 'opt-in retirements')
