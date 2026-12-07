# Virtual SOC: Automated DDoS Detection and Mitigation

I built a small security operations centre out of free tools and tested whether it could detect and block flood attacks on its own, with nobody watching the screen. Three virtual machines on an isolated network, a Python detector that scores traffic every five seconds, and automatic blocking through the Linux kernel.

Across 13 controlled flood sessions it **detected all 13 and automatically blocked 12**. The one it could not block is the most interesting result in the project, and this README spends as much time on that failure as on the successes.

This was my senior capstone at Southern University and A&M College, built over two semesters.

**Tools:** Python 3, Scapy, hping3, iptables, ipset, Plotly Dash, Nginx, VMware Fusion, Ubuntu 25.10 ARM64 — all free.

> **Isolated lab only.** Every test ran on a host-only network with no route to the internet. The flood commands in this repo are for a lab you own and control. Running them against anything else is illegal.

## Contents
- [The problem](#the-problem)
- [Architecture](#architecture)
- [How detection works](#how-detection-works)
- [How mitigation works](#how-mitigation-works)
- [Results](#results)
- [The spoofed flood: the one that got away](#the-spoofed-flood-the-one-that-got-away)
- [Troubleshooting log](#troubleshooting-log)
- [Reproducing the tests](#reproducing-the-tests)
- [Limitations](#limitations)
- [What I learned](#what-i-learned)
- [Repo layout](#repo-layout)
- [References](#references)

## The problem

Small organisations get hit by the same DDoS floods as large ones, but a school, nonprofit or small business usually has one or two IT people, no budget for commercial mitigation, and nobody sitting in front of a monitoring console. A flood can take a server down faster than one busy person can notice it, work out where it is coming from, and block it by hand.

So: can a handful of free tools on one small VM do that job automatically, and where exactly does that approach break?

## Architecture

| Machine | IP | Role |
|---|---|---|
| WebServer-VM | 192.168.100.10 | The target. Nginx, plus the detector, the ipset/iptables enforcement and the Dash dashboard |
| SOC-VM | 192.168.100.20 | Monitoring console. Views the dashboard in a browser; on the never-block list |
| Attacker-VM | 192.168.100.30 | Sends the floods with hping3 |

Ubuntu 25.10 ARM64 on VMware Fusion on an Apple Silicon Mac, on an isolated host-only network (`vmnet2`, 192.168.100.0/24) with static addressing and no internet route.

```
   Attacker-VM                 WebServer-VM                 SOC-VM
   192.168.100.30              192.168.100.10               192.168.100.20
   +-------------+             +----------------------+     +-------------+
   |   hping3    |  floods     |  Nginx :80           |     |  browser    |
   |             | ==========> |  detector.py         | --> |  :8050      |
   +-------------+             |   AF_PACKET capture  |     |  dashboard  |
                               |   PPS + entropy      |     +-------------+
                               |   ipset / iptables   |
                               +----------------------+
                                        |
                          isolated host-only vmnet2 (no route out)
```

**Note the design change.** My original plan had the SOC-VM sniffing traffic passively between the attacker and the server. That does not work — see the [troubleshooting log](#troubleshooting-log). Detection and enforcement had to move onto the machine being protected, which also happens to be where a host firewall is useful. The tradeoff is that the detector now competes for CPU with the server it defends, and that tradeoff shows up in the results.

## How detection works

[`src/detector.py`](src/detector.py) captures every packet arriving at the web server with Scapy's `AsyncSniffer` over AF_PACKET, and groups them into five-second windows. For each window it computes two numbers.

**Packets per second.** Straightforward volume.

**Shannon entropy of the source addresses**, which measures how spread out the senders are:

```
H = -Σ p_i · log₂(p_i)
```

where `p_i` is the share of the window's packets from source `i`. Entropy near zero means almost everything is coming from one sender. A useful way to read it: `2^H` is roughly the number of equally busy senders, so 1.5 bits is about three.

An alert fires when **PPS > 500** or **entropy < 1.5 bits**. The entropy check only runs on windows holding at least 100 packets, because when traffic is near-idle entropy is always low and would alarm constantly.

That 100-packet floor is doing more work than it looks. My idle lab reads **0.12 bits** — already under the 1.5 line. The floor is the only thing standing between this detector and a permanent false alarm, which is also why threshold calibration is near the top of my future work.

## How mitigation works

When an alert fires, `choose_response()` judges each source two ways. A source is blocked if it is **dominant** — at least **30%** of that window's traffic — or **persistent**, meaning at least 10% across two or more consecutive windows. The second rule catches a slower source that never owns a single window but will not go away. Anything else is marked `watch` and left alone.

A blocked address goes into an ipset, and a single iptables rule drops everything in the set.

Using ipset instead of one iptables rule per address is the difference between a hash lookup and walking a chain that grows with every block. The kernel does the dropping either way, which matters: when the Python dashboard froze under the heaviest attack, blocks already in place kept holding, because enforcement does not depend on my script staying responsive.

Five known lab addresses, including the SOC-VM, are on a never-block allowlist. The detector tears down every rule and the set it created on clean shutdown, so each run starts from a known state.

### Why blocks are permanent, and why there is no rate-limit tier

`choose_response()` has exactly one answer for a confirmed offender: block it, for the rest of the session (`BLOCK_TTL = 0`). I designed and then deliberately rejected two softer alternatives — a rate-limit tier that throttles rather than drops, and an escalating-TTL ladder for repeat offenders.

The reasoning: once a source is sustaining an overload, "I was just busy" is unfalsifiable from the defender's seat. A softer tier is reusable as cover by an attacker deliberately stressing the host just enough to degrade it while staying under the thresholds. And the repeat-offence ladder only existed because a TTL had been introduced in the first place — complexity generating more complexity.

`apply_ratelimit()` is implemented in the source but never reached. That is intentional: it keeps the choice legible as a policy decision rather than a missing capability. The honest counterargument is shared addresses — behind NAT or CGNAT, a permanent block punishes everyone on that address. It is inert in a flat /24 lab where every address is attributable to one host, and it would have to be solved before any real deployment.

The server also carries standing protections that do not depend on knowing who the attacker is:

- SYN cookies, so a SYN flood cannot fill memory with half-open connections
- Reverse-path filtering, dropping packets whose source makes no sense for the interface
- SYN backlog raised to 4,096
- 25 new connections per second per source
- Drop packets that match no tracked connection

## Results

All numbers below are from the final test round, **12 November 2026**, 18:13–18:55. Full per-window data in [`results/results-matrix.md`](results/results-matrix.md).

Baseline with no attack running: **12 PPS, 0.12 bits entropy, 2 sources.**

| Run | Attack | Peak PPS | Entropy | Top source | Caught by | Blocked |
|---|---|---|---|---|---|---|
| S1 | SYN, u1000 | 362 | 0.19 | 97% | **entropy only** | yes |
| S2 | SYN, u1000 | 797 | 0.10 | 99% | both | yes |
| S3 | SYN, u1000 | 461 | 0.17 | 97% | **entropy only** | yes |
| S4 | SYN, u200 | 70 | 0.61 | 85% | **entropy only** | yes |
| S5 | SYN, u200 | 3,337 | 0.03 | 100% | both | yes |
| S6 | SYN, u200 | 525 | 0.16 | 98% | both | yes |
| S7 | SYN, u50 | 5,073 | 0.02 | 100% | both | yes |
| S8 | SYN, u50 | 5,572 | 0.02 | 100% | both | yes |
| S9 | SYN, u50 | 6,870 | 0.02 | 100% | both | yes |
| S10 | UDP, u200 | 2,237 | 0.04 | 100% | both | yes |
| S11 | UDP, u200 | 3,040 | 0.03 | 100% | both | yes |
| S12 | UDP, u200 | 3,763 | 0.03 | 100% | both | yes |
| S13 | **spoofed SYN** | 4,944 | **14.29** | <1% | **volume only** | **no** |

Every real-source flood was blocked in the same window it was detected, and traffic returned to baseline within one to two windows.

### Neither signal was enough on its own

![Peak packet rate per session against the 500 PPS threshold](results/fig1-peak-rate.png)

Three sessions never crossed the rate threshold. **S4 peaked at 70 PPS — 14% of the line — and was still blocked**, because one machine was sending 85% of the traffic. A volume-only detector misses it completely.

![Source-IP entropy per session against the 1.5-bit threshold](results/fig2-entropy.png)

And the reverse: the spoofed flood pushed entropy *up*, far past the threshold, so only the volume check saw it. Volume caught what entropy missed, entropy caught what volume missed. Running both is the whole point.

### Peak PPS is not attack speed

S4 and S5 used the same hping3 setting (`u200`, about 5,000 packets/sec) but measured 70 PPS and 3,337 PPS. Peak PPS is the average over the five-second window in which the attack *started*, and the block lands at the end of that window. S4 began just before its window closed, so only ~300 attack packets were ever counted — under a tenth of a second of traffic. This is why the measured rates do not line up neatly with the nominal settings, and why the low/medium/high labels do not rise in order.

## The spoofed flood: the one that got away

S13 sent a random forged source address on every packet. The volume check flagged it immediately at 4,944 PPS. Nothing was blocked, and that is the correct behaviour — there was no single source to block, and blocking thousands of random addresses would have cut off real users. Correct, and the attack still was not stopped.

The entropy reading is my favourite number in the project. It hit **14.29 bits**, and that is not a coincidence:

```
log₂(20,000) = 14.29
```

The detector tracks at most 20,000 distinct sources per window to bound memory. The measurement landed exactly on the theoretical ceiling for a full source table, with 4,720 packets left untracked in the overflow counter. At 4,944 PPS a five-second window holds about 24,720 packets — so very nearly every single packet carried a different forged address. The number tells you both what the attacker did and where my own instrument ran out of room.

The dashboard also froze during this run while the detector kept logging in the terminal. Monitoring went dark at exactly the moment an operator would most want it.

Blocking by source address works right up until the source is a lie. That is the honest boundary of this approach, and it is why the conclusion is that a setup like this belongs in front of a real defence, not instead of one.

## Troubleshooting log

Most of what I learned came from things breaking.

**The SOC-VM could not see the attack.** My original design had the SOC-VM sniffing the traffic between attacker and server. It saw nothing, even with promiscuous mode on. VMware's virtual network behaves like a switch: frames go to the port they are addressed to and nowhere else. Promiscuous mode lets an interface keep frames it receives — it cannot conjure frames the switch never delivered. Detection moved onto the WebServer-VM, and the SOC-VM became the console. Proper port mirroring is in the future work.

**vmnet2 was on the wrong subnet, then was not isolated.** Two scripts in [`scripts/`](scripts/) fix this on the Fusion host. [`fix-vmnet2.sh`](scripts/fix-vmnet2.sh) re-points vmnet2 from 192.168.144.0/24 to the documented 192.168.100.0/24. [`isolate-vmnet2.sh`](scripts/isolate-vmnet2.sh) disables NAT so the lab has no path out, and strips the now-dead default-route option from DHCP so guests stop learning a gateway that does not exist. Both back up Fusion's config before touching it, and both print verification at the end — including the isolation proof I used for the report:

```bash
ping -c2 192.168.100.10   # peer reachable
ping -c2 1.1.1.1          # MUST fail: "Network is unreachable"
```

**Round one: the dashboard crashed under high-rate SYN floods** and I lost the data for two sessions. The first build installed one iptables rule per blocked address and had no source-table cap. For round two I moved enforcement to ipset, added the 20,000-source limit, and turned on the kernel hardening. All twelve real-source floods blocked cleanly after that, including the high-rate runs that had killed round one. The round-one failures are the reason the final results exist in the shape they do.

**Trailing events after a block.** Sessions 7, 8, 9 and 12 logged a second threshold event five seconds after mitigation. This is expected: AF_PACKET observes traffic *upstream* of netfilter, so dropped packets are still visible to the capture. They are marked `monitored` rather than re-actioned.

## Reproducing the tests

Requires root on the WebServer-VM — AF_PACKET capture, iptables and ipset all need it.

```bash
sudo apt install python3-scapy ipset nginx
sudo python3 src/detector.py
```

The dashboard comes up on `http://192.168.100.10:8050`; open it from the SOC-VM. Interface, addresses and thresholds are constants at the top of [`src/detector.py`](src/detector.py). To release a block by hand:

```bash
sudo ipset del soc_block <ip>
```

Stopping the detector with Ctrl-C removes every rule and the set it created.

### Attack commands

Run from the Attacker-VM (192.168.100.30). `-i uN` is hping3's inter-packet interval in **microseconds**, and it is the knob that sets intensity: `u1000` ≈ 1,000 pps nominal, `u200` ≈ 5,000, `u50` ≈ 20,000. Achieved rate lands lower — see [peak PPS is not attack speed](#peak-pps-is-not-attack-speed).

```bash
# SYN flood — sessions S1-S9. Vary -i to change rate:
#   u1000 = S1-S3,  u200 = S4-S6,  u50 = S7-S9
sudo hping3 -S -p 80 -i u1000 192.168.100.10

# UDP flood — sessions S10-S12
sudo hping3 --udp -p 80 -i u200 192.168.100.10

# Spoofed SYN flood — session S13, a new forged source on every packet.
# This is the run the detector sees but cannot block.
sudo hping3 -S -p 80 -i u200 --rand-source 192.168.100.10
```

Stop each run with Ctrl-C and read the packet total from hping3's own summary. The detector counts every IP packet reaching the host regardless of port, so the destination port affects what nginx does, not what the detector measures.

## Limitations

Stated plainly, because they bound everything above:

- **Closed lab, not the internet.** No real users, no real attacker, no real traffic mix.
- **Small sample.** Three runs per SYN rate, three UDP runs, one spoofed run, one final round. I report individual runs and ranges rather than averages I could defend statistically.
- **Five-second resolution.** I can say an attack was caught within a window, not to the second. Window size also makes peak PPS depend on *when* in a window an attack starts, as S4 shows.
- **Availability was never measured.** Return to baseline shows attack traffic stopped reaching the server. It does not show that a visitor could load the page throughout. The downtime half of my hypothesis still needs a direct test.
- **Thresholds were never calibrated.** Idle entropy of 0.12 bits already sits under the 1.5 line. An attack slower than about 20 PPS could slip under the packet floor entirely.
- **The allowlist is a standing risk.** An attacker who forged one of the five allowlisted addresses would never be blocked.
- **One IP is assumed to be one host.** Behind NAT, blocking one abusive client cuts off everyone sharing that address. Every lab host had its own address so this never bit me — it would have to be solved before any real deployment.
- **Blocks persist until the detector stops.** A real deployment needs blocks that expire on their own.
- **The detector shares CPU with the server it protects**, and Python capture tops out at 20,000 tracked sources per window.

## What I learned

**Two cheap signals beat one good one.** Volume and entropy each caught floods the other would have missed — three by entropy alone, one by volume alone. Neither could have carried the system.

**Blocking by source address has a hard floor.** Spoofing removes the thing the whole mitigation strategy depends on. No amount of tuning fixes that; it needs a different layer, like ingress filtering upstream.

**The instrument has limits, and they show up in the data.** A 14.29-bit entropy reading is a measurement of my own source table as much as of the attack. Knowing where your tooling saturates is part of reading your own results honestly.

**Put enforcement somewhere that survives your own code falling over.** The dashboard froze under the heaviest flood and the blocks held anyway, because ipset and iptables live in the kernel. That separation was not an accident after round one, and it is the design decision I would keep.

**Round one is where the learning was.** The failures — crashed dashboard, unblocked spoof — are what produced the ipset rewrite, the source cap and the hardening. The clean round-two numbers are a consequence of a messy round one.

## Repo layout

```
src/detector.py              detection + mitigation + dashboard (919 lines)
scripts/fix-vmnet2.sh        re-point Fusion's vmnet2 to 192.168.100.0/24
scripts/isolate-vmnet2.sh    disable NAT, prove the lab has no route out
results/results-matrix.md    full per-window measurements, 12 Nov 2026
results/fig1-peak-rate.png   peak PPS per session vs the 500 PPS threshold
results/fig2-entropy.png     source entropy per session vs the 1.5-bit threshold
docs/final-report.pdf        full capstone report, APA
docs/presentation.pdf        capstone defence slides
```

## References

- Eddy, W. (2007). *TCP SYN flooding attacks and common mitigations* (RFC 4987). IETF. https://doi.org/10.17487/RFC4987
- Ferguson, P., & Senie, D. (2000). *Network ingress filtering* (BCP 38, RFC 2827). IETF. https://doi.org/10.17487/RFC2827
- Høiland-Jørgensen, T., et al. (2018). The eXpress data path. *CoNEXT '18*, 54–66. https://doi.org/10.1145/3281411.3281443
- Mirkovic, J., & Reiher, P. (2004). A taxonomy of DDoS attack and DDoS defense mechanisms. *ACM SIGCOMM CCR, 34*(2), 39–53. https://doi.org/10.1145/997150.997156
- Moharir, M., et al. (2020). Scapy scripting to automate testing of networking middleboxes. *ASTESJ, 5*(2), 293–298. https://doi.org/10.25046/aj050238
- Son, J., Irrechukwu, C., & Fitzgibbons, P. (2012). Virtual lab for online cyber security education. *Communications of the IIMA, 12*(4), Article 5. https://doi.org/10.58729/1941-6687.1200
- Tsobdjou, L. D., Pierre, S., & Quintero, A. (2022). An online entropy-based DDoS flooding attack detection system with dynamic threshold. *IEEE TNSM, 19*(2), 1679–1689. https://doi.org/10.1109/TNSM.2022.3142254

---

Jai Barber · B.S. Computer Science (Cybersecurity), Southern University and A&M College
