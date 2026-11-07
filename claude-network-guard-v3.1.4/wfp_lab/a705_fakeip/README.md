# A7-05 Fake-IP / TUN / DNS isolated fixture

This fixture uses real Mihomo **v1.19.33** in newly created Linux user, network,
mount and PID namespaces. Its independent DNS, SOCKS5 and target services are
synthetic. The peer has no uplink, default route or forwarding. It does not run a
Windows WFP writer, inspect real Claude traffic or change a running host proxy.
The result applies to the fixed IPv4 TCP and UDP/TCP DNS matrix only.

The measured run and its limitations are described in
[the A7-05 report](../../A750P0-A7-05-FAKEIP-TUN-DNS-RESULT-2026-11-07.md).
`evidence-manifest-9bcd.json` pins every file in the successful evidence bundle;
`replay-summary-9bcd.json` contains its independently derived counts and identities.
Raw evidence is stored locally at `C:\CDKTemp\CNG-A705-FakeIP-20261107`.

## Files

- `launch.py`: unprivileged outer launcher, host before/after snapshots, unique
  output directory, 240-second process deadline and namespace launch.
- `run_lab.py`: requires PID 1, namespace UID 0, four namespace IDs different
  from the supplied parent context, and a fresh network namespace with only lo
  before setup. Creates the closed veth topology, runs the fixed matrix, records
  raw API/client responses and route readbacks, then removes the owned topology.
- `peer.py`: independent process in a separate network namespace; synthetic DNS,
  SOCKS5 nodes A/B and target services. Logs raw requests, responses and tuples.
- `pcap_evidence.py`: bounded classic-PCAP parser and TCP stream reassembly.
- `review_run.py`: read-only replay from a fixed 31 TCP / 25 DNS plan. Checks raw
  DNS, client and SOCKS bytes, independent target records, API metadata, all eight
  captures, namespace identities, host readbacks and cleanup. It does not accept
  a runner's `expected` or `complete` flag as proof.
- `test_*.py`: ten synthetic decoder tests, three pure reviewer controls, and
  one real-capture test with nine independent mutation subcases.

## Reproduce in a reviewed Linux environment

Prerequisites: Python 3.12, `iproute2`, `util-linux` (`unshare` / `nsenter` /
`mount`), `tcpdump`, `/dev/net/tun`, and unprivileged user/network namespaces.
The measured environment was WSL2 Linux 6.6.114.1 x86_64. Do not use `sudo` to
bypass the namespace guard or invoke `run_lab.py` directly in a host namespace.

Obtain the exact official release asset named by `binary-review.json`. Verify
the compressed size and SHA-256 before decompressing, then verify the binary:

```text
archive: mihomo-linux-amd64-v1-v1.19.33.gz
bytes:   22893964
SHA256:  8ec92e7b2fdc6b853ba00156bab7e4e965c8b0d843b8c4ac8ab98795f02ad524
binary:  mihomo-v1.19.33
bytes:   62079102
SHA256:  19cbe7ba1523a92ed2d0a30716ea093de57db05b7844db23de2b9c21fd7a1afa
```

Place the executable next to `launch.py`. No binary is committed. Inspect the
fixture and execute from this directory as an ordinary user:

```sh
python3 -B launch.py
python3 -B review_run.py --evidence run-NEW_NONCE
python3 -B -m unittest test_pcap_evidence test_review_run -v
A705_COMPLETE_EVIDENCE=run-NEW_NONCE python3 -B -m unittest test_review_run -v
```

The optional real-capture test otherwise skips its native section. The archived
final test log has **no skips**. A host address/route/rule or DNS-file difference,
missing packet evidence, incomplete cleanup, failed child or late failed-case
delivery rejects the run. Preserve the entire rejected run before investigating;
do not edit its raw records to make replay pass.

The fixture's filesystem is shared with the invoking user except for private
mounts over hosts/resolv.conf and `/run`; namespaces here isolate network and
process lifetime, not arbitrary untrusted filesystem activity. Use only the
reviewed sources and the verified release binary. No external subscription,
real proxy node or production credentials are required.
