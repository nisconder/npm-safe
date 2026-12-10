"""Compare a built scanner with both locked v25 controls, using only verified local archives."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
import json
import os
import runpy
import subprocess
import sys

here = Path(__file__).resolve().parent
prev = runpy.run_path(str(here.parent/'v25-controls.py'))
old = prev['old']
dist = Path(sys.argv[1]).resolve(strict=True)
output = Path(sys.argv[2]).resolve()
def manifest():
    return {p.relative_to(dist).as_posix():sha256(p.read_bytes()).hexdigest()
            for p in sorted(dist.rglob('*')) if p.is_file() and p.suffix in ('.js','.json')}
def save(path,data):
    path.write_bytes((json.dumps(data,indent=2)+'\n').encode())

pins=manifest()
assert len(pins)>=120
build=sha256(json.dumps(pins,sort_keys=True).encode()).hexdigest()
output.mkdir(parents=True,exist_ok=True)
rows=output/'controls.jsonl'
assert not rows.exists()
prior_rows=here.parent/'v25-controls.jsonl'
summary=json.loads((here.parent/'v25-controls.json').read_bytes())
assert old.sha(prior_rows.read_bytes())==summary['rowsSha256']
observed={old.identity(r):r for r in old.ledger(prior_rows)}
prev['validate'](False)
jobs,_=prev['verified_jobs']()
inputs=[(job,prev['local_path'](job)) for job in jobs]
assert len(observed)==len(inputs)==304 and all(src and src.is_file() for _,src in inputs)
env={k:v for k,v in os.environ.items() if k not in ('NODE_OPTIONS','OPENAI_API_KEY','DEEPSEEK_API_KEY')}
counts={m:Counter() for m in ('static','indexed')}
diffs=[]
with ExitStack() as stack:
    modes={m:stack.enter_context(subprocess.Popen(['node',str(here/'replay.mjs'),str(dist),str(prev['INDEX']),m],
        env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE)) for m in counts}
    archives=stack.enter_context(ThreadPoolExecutor(max_workers=6))
    workers=stack.enter_context(ThreadPoolExecutor(max_workers=2))
    log=stack.enter_context(rows.open('xb'))
    try:
        for offset in range(0,len(inputs),8):
            batch=inputs[offset:offset+8]
            for (job,_),(packet,error) in zip(batch,archives.map(prev['packet_for'],batch)):
                assert not error,error
                coord=old.identity(job[0])
                prior=observed[coord]
                assert packet['archiveSha256']==prior['archiveSha256']
                row={k:prior[k] for k in ('name','version','groups','archiveSha256','sourceFingerprint')}
                futures={m:workers.submit(old.collect.exchange,proc,packet) for m,proc in modes.items()}
                for m,future in futures.items():
                    result=future.result()
                    baseline=prior['v25' if m=='static' else 'v25LocalFirst']
                    assert result['coverage']==baseline['coverage'] and result['modelCalls']==result['tokens']==0
                    if m=='indexed': assert result['advisory']==baseline['advisoryStatus']
                    counts[m][result['level']]+=1
                    if result['level']!=baseline['level']:
                        diffs.append(dict(name=coord[0],version=coord[1],mode=m,before=baseline['level'],after=result['level']))
                    row[m]=result
                log.write((json.dumps(row,separators=(',',':'))+'\n').encode())
            log.flush()
            if offset%64==0: print(offset+len(batch),'of',len(inputs),flush=True)
    finally:
        for worker in modes.values(): worker.stdin.close()
        for worker in modes.values(): assert worker.wait(timeout=60)==0
assert manifest()==pins
save(output/'compiled.json',pins)
result=dict(build=build,compiledRuntimeFiles=len(pins),baselineRowsSha256=summary['rowsSha256'],
            archiveCount=len(inputs),modes=counts,changes=diffs,modelCalls=0,modelTokens=0,
            outputRowsSha256=old.sha(rows.read_bytes()))
save(output/'controls.json',result)
print(json.dumps(result),flush=True)
