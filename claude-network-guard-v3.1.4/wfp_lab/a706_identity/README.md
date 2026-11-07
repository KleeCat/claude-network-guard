# Independent A7-06 native replay

`review_a706.py` reads a completed native capture offline. It does not launch a
process, call Windows/WFP, open a socket, build a program or use Git. It requires
the exact reviewed source and both frozen PE hashes, not merely filenames or
summary claims. Scope is limited to the 24 fictional-file IPv4-loopback flows.

The command is:

```text
python3 review_a706.py --stdout <a706-native.stdout.txt> --stderr <a706-native.stderr.txt> --nonce <native-run-nonce> --receipts <a706-child-receipts.zip> --writer <CNG-A706-Writer.exe> --upgrade <CNG-A706-Upgrade.exe> --source <A706.cpp>
```

A successful result binds all 24 text results to their 128-byte helper records,
all five parent/child records to their 128-byte graphs, the actual nonce request
and ACK frames, seven unique exact-tuple drop witnesses, five exhaustive Enum2
observations, 19 closed Jobs, before/after file hashes and AppIDs, the unchanged
A session/filter and independently observed object absence. A partial capture,
unknown field, extra/missing record or changed frozen source/PE is rejected.

The parent must independently verify the external VM/guest ownership and
isolation, transfer hashes, collection restoration, separate absence invocation,
unchanged protected VMs/switches and final VM-off state. This replay deliberately
does not treat a wrapper's `Matches`, `Failure` or `production_authorized` value
as proof of those external conditions.

To exercise the actual native capture and its mutation controls, create a JSON
file with these seven keys. All file values are absolute paths in the environment
running Python; `nonce` is the native run nonce, distinct from the VM owner nonce.

```json
{
  "stdout": "<absolute path to a706-native.stdout.txt>",
  "stderr": "<absolute path to a706-native.stderr.txt>",
  "nonce": "<32 lower-case hexadecimal characters>",
  "receipts": "<absolute path to a706-child-receipts.zip>",
  "writer": "<absolute path to CNG-A706-Writer.exe>",
  "upgrade": "<absolute path to CNG-A706-Upgrade.exe>",
  "source": "<absolute path to reviewed A706.cpp>"
}
```

Then run from the repository workspace:

```text
A706_WFP_CAPTURE=<absolute JSON path> PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s work/a706-wfp-live/replay -p test_review_a706.py -v
```

The suite contains eleven test methods: two parser/matrix tests, the complete native
replay, seven groups containing 46 deliberate native-evidence mutations and a
check that complete replay cannot use process or socket APIs. When no capture
JSON is supplied, all nine native-dependent methods explicitly skip. That
source-only result is not a native acceptance result; acceptance requires all
eleven methods to pass with no skips against the actual capture.

Mutation controls include a coherently replaced A filter across all dependent
rows, a coherently changed child version across both text and raw binary,
forged automatic inheritance, non-target rejection, lost ACK, changed AppID
observations, wrong WFP direction/layer/filter/loopback/flags/error, Job counts,
parent identity, incomplete enumeration, stale cleanup, missing or reordered
records, malformed archives, and substituted source or PE bytes.
