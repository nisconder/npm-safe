"""Summarize aggregate outcomes from two pinned, offline npm-safe static panels."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

prefix = 'paired-panels/replay-11b2877690cc'
hashes = {
    prefix + '-builds.json': '1606fbcf2ffb88d7ff5b730fdd079dea814d3148bafcbd7b673b2e0de9bbb334',
    prefix + '-screened.json': '773cf2453271366e2024e40e941dab92e65d4619a4edce16ebc1635aab67b3e5',
    'controls-r2/controls.jsonl': '7cff33cc8f7d7e30dbab827dc7f36c960245a1dcb28f7db670efa058df5b0d91',
}


def check(value, description):
    if not value:
        raise ValueError(description)


def load(root, name):
    data = (root / name).read_bytes()
    check(hashlib.sha256(data).hexdigest() == hashes[name], 'Unexpected input digest for ' + name)
    return data


def summarize(root):
    runtime = json.loads(load(root, prefix + '-builds.json'))['candidate']
    check(runtime == json.loads((root / 'controls-r2/compiled.json').read_bytes())
          and len(runtime) == 121, 'Runtime mismatch')
    rows = [entry for entry in json.loads(load(root, prefix + '-screened.json'))
            if entry.get('eligibleHistoricalDedup') and entry['indexLookup']['base'] == 'no-match']
    controls = [json.loads(line) for line in load(root, 'controls-r2/controls.jsonl').splitlines()]
    selected = [r for r in rows if r.get('candidate') and r['candidate'].get('verified')]
    check((len(rows), len(selected), len(controls)) == (116, 111, 304), 'Unexpected denominator')
    check(len({x['archiveSha256'] for x in selected + controls}) == 415, 'Shared archive')
    positive = [r['candidate'] for r in selected]
    negative = [r['static'] for r in controls]
    for result in positive + negative:
        check(result['modelCalls'] == result['tokens'] == 0, 'Model evidence in static panel')
        check(isinstance(result['rules'], list) and all(isinstance(rule, str) and rule
              for rule in result['rules']), 'Missing recorded rule IDs')
        if result['level'] == 'safe':
            check(result['coverage'] == 'complete', 'Safe decision with incomplete scan')
    missed = Counter(frozenset(x['rules']) for x in positive if x['level'] == 'safe')
    cleared = Counter(frozenset(x['rules']) for x in negative if x['level'] == 'safe')
    shared = missed.keys() & cleared.keys()
    shared_mal = sum(missed[key] for key in shared)
    shared_ben = sum(cleared[key] for key in shared)
    check(sum(any(frozenset(p['rules']) == frozenset(n['rules'])
                  for n in negative if n['level'] == 'safe')
              for p in positive if p['level'] == 'safe') == shared_mal, 'Inconsistent match count')
    return {
        'scope': 'Post hoc static-only comparison. Retrospective, non-representative panels. Does not change runtime decisions.',
        'inputsSha256': hashes, 'matchingRuntimeFiles': len(runtime),
        'unavailableHistoricalVersionsExcluded': len(rows) - len(selected),
        'maliciousPanel': dict(Counter(x['level'] for x in positive)),
        'benignPanel': dict(Counter(x['level'] for x in negative)),
        'maliciousUnknownByCoverage': dict(Counter(x['coverage'] for x in positive
                                                   if x['level'] == 'unknown')),
        'alreadyCleared': {
            'falseSafe': sum(missed.values()), 'trueSafe': sum(cleared.values()),
            'falseSafeNoFindings': missed[frozenset()], 'trueSafeNoFindings': cleared[frozenset()],
            'falseSafeWithFindings': sum(missed.values()) - missed[frozenset()],
            'trueSafeWithFindings': sum(cleared.values()) - cleared[frozenset()],
            'falseSafeWithSameIdSetAsSomeTrueSafe': shared_mal,
            'trueSafeWithSameIdSetAsSomeFalseSafe': shared_ben,
            'maxPossibleNewAlertsOnMaliciousWithoutAdditionalControlAlertsUsingOnlyRuleIdSets':
                sum(missed.values()) - shared_mal,
        },
        'limits': [
            'Only already-cleared packages are compared. Ignore multiplicity, location, context and severity. Empty sets count as equal.',
            'A shared set of finding IDs does not imply that programs or underlying evidence are identical.',
            'The upper bound applies only on these panels to deterministic reclassification of cleared rows using only the set of rule IDs. It is not a forecast or a bound for models with richer features.',
        ],
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path, help='Directory containing paired-panels and controls-r2')
    print(json.dumps(summarize(parser.parse_args().root), ensure_ascii=False, indent=2))
