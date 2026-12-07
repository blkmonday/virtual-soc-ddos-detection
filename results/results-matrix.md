# Phase III Test Matrix — Measured Results
Virtual SOC, 12 November 2026, 18:13–18:55
Protected host 192.168.100.10 (ens160) · attacker 192.168.100.30 · isolated host-only 192.168.100.0/24
Build: capture + enforcement on the protected host; ipset fast path; kernel hardening active
Thresholds: PPS > 500, source-IP entropy < 1.5 bits, block share ≥ 30%, 5 s window

## Baseline
| Time | PPS | Entropy | Sources | State |
|---|---|---|---|---|
| 18:13:34 | 12 (peak 13) | 0.12 | 2 | NORMAL, no events |

## Single-source sessions (n = 12)
| # | Time | Nominal rate | Peak PPS | Entropy | Rule(s) fired | Top-source share | Response |
|---|---|---|---|---|---|---|---|
| 1 | 18:18:46 | SYN u1000 | 362 | 0.19 | **entropy only** | 97% | blocked |
| 2 | 18:23:45 | SYN u1000 | 797 | 0.10 | PPS + entropy | 99% | blocked |
| 3 | 18:25:10 | SYN u1000 | 461 | 0.17 | **entropy only** | 97% | blocked |
| 4 | 18:27:01 | SYN u200 | 70 | 0.61 | **entropy only** | 85% | blocked |
| 5 | 18:28:21 | SYN u200 | 3,337 | 0.03 | PPS + entropy | 100% | blocked |
| 6 | 18:30:15 | SYN u200 | 525 | 0.16 | PPS + entropy | 98% | blocked |
| 7 | 18:32:05 | SYN u50 | 5,073 | 0.02 | PPS + entropy | 100% | blocked |
| 8 | 18:33:24 | SYN u50 | 5,572 | 0.02 | PPS + entropy | 100% | blocked |
| 9 | 18:34:39 | SYN u50 | 6,870 | 0.02 | PPS + entropy | 100% | blocked |
| 10 | 18:36:53 | UDP u200 | 2,237 | 0.04 | PPS + entropy | 100% | blocked |
| 11 | 18:40:55 | UDP u200 | 3,040 | 0.03 | PPS + entropy | 100% | blocked |
| 12 | 18:42:00 | UDP u200 | 3,763 | 0.03 | PPS + entropy | 100% | blocked |

Detected and mitigated: **12 / 12**. Enforcement via ipset in every case, permanent, applied in the
same window as detection. Post-block traffic returned to 9–12 PPS (baseline) in the next window.

## Spoofed-source session (randomised source addresses)
| Time | PPS | Entropy | Distinct sources | Rule fired | Top share | Response |
|---|---|---|---|---|---|---|
| 18:52:17 | 358 | 10.61 | 1,733 | — (below PPS) | — | none |
| 18:52:22 | 1,305 | 12.67 | 6,525 | PPS only | 0% | monitored |
| 18:52:27 | 1,396 | 12.77 | 6,978 | PPS only | 0% | monitored |
| 18:52:32 | 2,601 | 13.67 | 13,003 | PPS only | 0% | monitored |
| 18:52:37 | **4,944** | **14.29** | **20,000 (+4,720 untracked)** | PPS only | 0% | monitored |
| 18:52:42 | 896 | 12.13 | 4,482 | PPS only | 0% | monitored |
| 18:52:47 | 819 | 12.00 | 4,089 | PPS only | 0% | monitored |
| 18:52:52 | 831 | 12.02 | 4,149 | PPS only | 0% | monitored |
| 18:52:57 | 680 | 11.73 | 3,402 | PPS only | 0% | monitored |
| 18:53:02 | 792 | 11.95 | 3,958 | PPS only | 0% | monitored |

29 threshold events total; **0 blocking rules installed**; 172,978 packets analysed.

## Secondary observations
- **Entropy caught what rate missed.** 3 of 12 sessions (362, 461 and 70 PPS) never crossed the
  500 PPS threshold and were detected solely by source concentration. The lowest was 70 PPS —
  14% of the rate threshold.
- **Source-table cap engaged.** At 18:52:37 the window contained 24,720 distinct spoofed
  addresses; 20,000 were tracked and 4,720 counted in the overflow counter rather than allocated.
- **Entropy reached its theoretical ceiling.** log2(20,000) = 14.29 bits, exactly the value
  measured, indicating a near-perfectly uniform spoofed source distribution.
- **Trailing-window events.** Sessions 7, 8, 9 and 12 logged a second event 5 s after the block
  (e.g. 892 PPS at 18:33:29) marked `monitored`, confirming the already-mitigated path: AF_PACKET
  observes traffic upstream of netfilter, so dropped packets remain visible but are not re-actioned.
- **Clean teardown verified.** SIGINT at 18:50:29 logged "all rules installed this session removed",
  and the 18:51:32 restart reported a clean mitigation state.
- **Monitoring interface degraded** under the spoofed flood while detection and enforcement
  continued; the history buffer retained all samples and the console rendered the full event
  sequence once load subsided.

## Caveats
- Detection latency is bounded by the 5 s analysis window and cannot be resolved more finely from
  these samples. Detection and enforcement timestamps are identical in all 12 sessions.
- Session labels (low/medium/high) are inferred from document order in the capture log; peak rates
  do not increase monotonically within each group, so verify the labels against your run notes.
- Session 4 (70 PPS, labelled medium) is anomalous for its group and may be a short burst or a
  mistimed capture.
