import assert from 'node:assert/strict';
import { test } from 'node:test';
import { planEvidenceReview, summarizeReviewCandidate, type EvidenceCandidate } from '../src/index.js';

const release = (n: number, p: Partial<EvidenceCandidate> = {}): EvidenceCandidate => ({
  id: n.toString(16).padStart(64,'0'), level:'safe', coverage:'complete', ...p,
});
const limit = {maxPackages: 2, maxSummaryChars: 12000};
const activity = {phase:'postinstall',operation:'external-request'} as const;
const startup = {activities:[activity], reviews:[], deferredRuntimePaths:0};
const unknown = release(8,{level:'unknown', startup:{...startup,reviews:[{reason:'analysis-limit'}]}});
const observed = release(5,{startup});
const plain = release(3);

test('ranks eligible reviews separately from alerts and preserves all input ratings', () => {
  const rows = [release(1,{level:'suspicious'}), plain, observed, unknown, release(9,{level:'dangerous'})];
  const before = JSON.stringify(rows);
  const result = planEvidenceReview(rows,limit);
  assert.deepEqual(result.selected.map(x=>x.id), [unknown.id,observed.id]);
  assert.deepEqual(result.alreadyAlerted, [rows[0].id,rows[4].id]);
  assert.equal(result.remaining,1);
  assert.equal(result.summaryChars,result.selected.reduce((total,x)=>total+x.summary.length,0));
  assert.equal(JSON.stringify(rows),before);
  assert.deepEqual(planEvidenceReview([...rows].reverse(),limit),result);
});

test('observational deltas require comparable coverage and must appear in the later release', () => {
  const change = {status:'comparable' as const,reasons:[],beforeOnly:[],afterOnly:[activity],shared:[]};
  const original = summarizeReviewCandidate(observed);
  assert.ok(summarizeReviewCandidate({...observed,change}).priority > original.priority);
  assert.deepEqual(summarizeReviewCandidate({...observed,change:{...change,status:'limited'}}),original);
  assert.deepEqual(summarizeReviewCandidate({...plain,change}),summarizeReviewCandidate(plain));
});

test('checks package and character limits independently, skipping a large summary that will not fit', () => {
  const length = summarizeReviewCandidate(plain).summary.length;
  for (const maxSummaryChars of [0,length-1,length,length+1]) {
    const result = planEvidenceReview([plain,unknown],{...limit,maxSummaryChars});
    assert.deepEqual(result.selected.map(r=>r.id),maxSummaryChars>=length?[plain.id]:[]);
    assert.ok(result.summaryChars<=maxSummaryChars);
  }
  assert.equal(planEvidenceReview([unknown],{...limit,maxPackages:0}).selected.length,0);
  assert.equal(planEvidenceReview([release(2),plain,release(1)],limit).selected[0].id,release(1).id);
});

test('drops untrusted payloads, locations and labels and rejects malformed records', () => {
  const extra = {...observed,label:'redacted', source:'redacted',startup:{...startup,activities:[
    {...activity,location:'redacted',secret:'redacted'}, activity,
  ]}};
  assert.deepEqual(summarizeReviewCandidate(extra),summarizeReviewCandidate(observed));
  for (const maxPackages of [-1,0.1,NaN,Infinity,Number.MAX_SAFE_INTEGER+1]) {
    assert.throws(()=>planEvidenceReview([plain],{...limit,maxPackages}),RangeError);
  }
  assert.throws(()=>planEvidenceReview([plain,plain],limit),/Duplicate/);
  assert.throws(()=>planEvidenceReview([{...plain,id:'raw'}],limit),/Invalid/);
  assert.throws(()=>planEvidenceReview([{...unknown,level:'safe'}],limit),/Inconsistent/);
  const unsafe = {...startup,activities:[{...activity,operation:'raw' as never}]};
  assert.throws(()=>planEvidenceReview([release(8,{startup:unsafe})],limit),/Unsupported/);
});
