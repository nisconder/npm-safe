# npm scanner evaluation, 10 December 2026

The [12 December follow-up](./resume-20261212.md) separates static checks from updated advisory lookups and records the current local checkpoints. The measurements below describe the earlier build.

The December 3 DeepSeek Flash baseline flagged 4 of 18 malicious releases on its own. The combined product flagged 7 of 18. Of 12 benign controls, the combined product cleared nine, flagged one and returned two unknown verdicts. The archived batch took 351.254 s and used 535,062 model tokens.

| Evaluation at product commit `37225bfca6ae` | Result |
|---|---|
| Original 30 with frozen registry inputs and the prebuilt advisory index | 18/18 malicious and 12/12 benign correctly classified, zero model tokens. Seven fresh processes had a median batch time of 2.575 s, a 136.4× speedup against the historical batch. All 18 positives matched advisories. Download and index construction are outside this timing. |
| Public releases scanned without the advisory index | The 11-file check recovered one known November development case, raising its group from 2/7 to 3/7. The larger preregistered panels remained at 14/79 and 18/29. Two additional selected versions lacked obtainable archives. Source overlap prevents treating these panels as independent evidence of protection from new threats. |
| Lockfile with 17 withdrawn versions | Seven explicitly listed releases now retain a dangerous advisory in both the SDK and CLI. Previously there were zero dangerous reports. The other ten had package-wide or range evidence only. The final CI summary has seven dangerous, two unknown and eight errors. The build is blocked in both versions. |
| 304 distinct benign archives before the separate maintenance-script change | 198 safe, 101 unknown and five existing alerts, including fastify. 225 full scans and 79 partial scans. Local-first and deep-only results agreed on every version. |
| One package and its nearest contemporary upstream | Offline official tokenizer counts fell from 420,175 to 100,710 source tokens using four context lines on both sides of the difference. The 76.03% saving excludes prompts, metadata, output and reasoning. No model was called. |

`davexbaileys@2.5.27` obtains a target from its default configuration when the connection opens. The public entry, option merge and protocol implementation establish the behavior across files. Its public advisory appeared about 12.841 s after publication. The improvement is a retrospective regression for a known release. [Published advisory](https://osv.dev/vulnerability/MAL-2026-20950)

The miss-rate objective is at most 0.6111% against the combined historical baseline. Unknowns and operational failures on selected malicious versions count as missed detections. The present evidence does not establish this objective for new attacks. The differential comparison follows the idea of checking changes in external interactions. The model cascade literature motivates spending review requests on unresolved cases. [RogueOne](https://www.cs.columbia.edu/~junfeng/papers/rogueone/) · [FrugalGPT](https://arxiv.org/abs/2305.05176)

The development branch is based on release `v2.0.4`. The annotated local tag `bench/npm-safe-20261210/baseline` identifies the previously uncommitted scanner used for the comparisons. The default-configuration fix is `99cb332616f4`, the withdrawn advisory fix is `4709fc0eccce` and the registry tombstone follow-up is `37225bfca6ae`. Both API and CLI regression tests use local fixtures. The scanner repository supplies the regression tests and this directory records the input and output digests from the study. [Measurements](./measurements.json)
