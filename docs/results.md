Default thresholds, 50 synthetic 24-hour logs (seeds 0-49), 49,029 lines in total.

| Injected scenario | Injected | Detected |
| --- | ---: | ---: |
| Password guessing, one account (T1110.001) | 100 | 100 |
| Password spraying (T1110.003) | 100 | 100 |
| Successful login after failures (T1078) | 50 | 50 |
| Low-and-slow guessing, ~1 try / 10 min (expected miss) | 50 | 0 |

Alerts raised on non-attacker IPs (false alerts): **0** of 300 alerts.
Throughput on this machine: about 52k log lines per second (single process).
