# A7-05 fake-prefix routing follow-up

See [the measured report](../../A750P0-A7-05-BOUND-SOURCE-RESULT-2026-11-07.md).
This is an isolated Linux experiment, not a deployed application kill switch.
It reuses the frozen [A7-05 base](../a705_fakeip/README.md), independent peer,
PCAP parser and raw DNS/SOCKS helpers without changing their original sources.

`launch.py` verifies the official binary hash before execution, reads host IPv4
and IPv6 state, and starts four fresh rootless namespaces. `run_bound.py`
subclasses the base fixture for a fixed 21 TCP / 4 DNS matrix. It adds only two
rules in the owned namespace: fake-prefix lookup 2705 at 9702, followed by
fake-prefix prohibit at 9703. The latter remains while TUN is stopped and is
explicitly removed before final RPDB comparison.

`review_bound.py` independently derives twelve target ACKs, three Mihomo
rejections, four physical fake-address bypass observations, and two local
prohibitions. It checks all five captures and requires no physical SYN for the
prohibited cases. Binding a real target address still bypasses the selector;
this remaining gap is an affirmative ACK control, not an omitted case.

To reproduce in a reviewed Linux environment, satisfy the base fixture's
prerequisites and place its verified `mihomo-v1.19.33` binary beside `launch.py`.
No binary is committed. Run as an ordinary user:

```sh
python3 -B launch.py
python3 -B review_bound.py --evidence run-NEW_NONCE
A705_BOUND_COMPLETE_EVIDENCE=run-NEW_NONCE python3 -B -m unittest test_review_bound -v
```

The native test otherwise skips; the archived four-test final log has no skip
and includes twelve independent mutation subcases. Evidence lives at
`C:\CDKTemp\CNG-A705-Bound-20261107`. The committed manifest pins every archived
file; the summary pins identities and packet hashes. The candidate does not
change a host proxy, real application, Windows WFP or production policy.
