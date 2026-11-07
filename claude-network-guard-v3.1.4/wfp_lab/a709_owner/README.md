# A7-09 isolated ingress owner and upstream lifecycle fixture

See [the measured report](../../A750P0-A7-09-INGRESS-OWNER-RESULT-2026-11-07.md).
This is a rootless Linux simulation of owner freshness and reporting, not a
Windows WFP blocker or a port authentication mechanism.

Three separate processes using the same interpreter and script take turns
listening at 127.0.0.1:7898. Each relays fixed nonce/case JSON to an independent
peer at 192.0.2.2:9443. The replacement deliberately returns a correct final ACK:
LISTEN and functionality must not inherit the earlier PID/start-time/inode trust.
The independent 9444 listener stays up during the 9443 target failure.

`launch.py` snapshots host IPv4/IPv6 state and files, hashes sources before and
after, and creates new user/net/mnt/pid namespaces. `run_owner.py` requires all
four to differ from the parent, root mapped to a single non-root host UID and a
fresh lo-only network before creating the closed veth. Neither end has a default
route, forwarding or uplink. It reads owner /proc identities independently of
service self-report, runs twenty fixed cases, captures three interfaces and
checks process/listener/routing cleanup.

`port_owner.py` implements a bounded relay and private UNIX control lifecycle.
`peer.py` independently witnesses final requests and provides the unrelated
control service. `review_owner.py` reads raw captures, fixed plans, proc/FD/inode
records, payloads and service events. It derives owner/fault/recovery results
without trusting the runner's declared status. It uses the frozen PCAP decoder
from the sibling `a705_fakeip` fixture.

Prerequisites: Python 3.12, iproute2, util-linux, tcpdump and unprivileged user /
network namespaces. No proxy binary, external resolver, subscription or secret
is used. In a reviewed Linux environment, run as an ordinary user:

```sh
python3 -B port_owner.py --self-check
python3 -B peer.py --self-check
python3 -B launch.py
python3 -B review_owner.py --evidence run-NEW_NONCE
A709_COMPLETE_EVIDENCE=run-NEW_NONCE python3 -B -m unittest test_review_owner -v
```

The final five-test log has no skip and includes twelve mutation subcases.
Keep all rejected runs unchanged. Evidence is archived at
`C:\CDKTemp\CNG-A709-Owner-20261107`. The committed manifest pins the raw files and
source snapshots. The fixture's general filesystem remains shared with the
invoking user outside its private hosts/resolv.conf and /run mounts; only run
the reviewed sources. This does not validate real applications, Windows WFP,
all protocols, endpoint authentication or production fail-closed enforcement.
