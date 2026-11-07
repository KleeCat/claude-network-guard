"""Tamper recorded boundary/transport metadata while preserving native bytes."""
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from review_a706_outer import review


@unittest.skipUnless(os.environ.get('A706_WFP_OUTER'), 'complete native outer capture required')
class OuterCaptureTests(unittest.TestCase):
    def test_native_outer_capture(self):
        self.assertTrue(review(Path(os.environ['A706_WFP_OUTER']))['verified'])

    def test_mutations_reject_even_without_native_byte_changes(self):
        original = Path(os.environ['A706_WFP_OUTER'])
        changes = (
            ('host-preflight.json', lambda r: r.update(VMNICs=1)),
            ('host-runtime.json', lambda r: r.update(VM='00000000-0000-0000-0000-000000000000')),
            ('a706-vm-created.json', lambda r: r.update(Id='00000000-0000-0000-0000-000000000000')),
            ('a706-vm-created.json', lambda r: r.update(MemoryStartup=4294967296)),
            ('a706-boot-complete.json', lambda r: r.update(ProtectedUnchanged=False)),
            ('a706-setup-clean.json', lambda r: r['Hygiene'].update(UnattendedCredentialRemoved=False)),
            ('a706-setup-clean.json', lambda r: r.update(Nonce='0'*32)),
            ('guest-runtime.json', lambda r: r.update(WriterPID=r['WriterPID']+1)),
            ('host-preflight.json', lambda r: r.update(UTC='2099-01-01T00:00:00Z')),
            ('guest-runtime.json', lambda r: r['Before'].update(NonLoopbackAddresses=1)),
            ('guest-runtime.json', lambda r: r['After'].update(OwnerNonce='0' * 32)),
            ('guest-runtime.json', lambda r: r['Collection'].update(Restored=1-r['Collection']['Original'])),
            ('guest-runtime.json', lambda r: r['AbsenceResult'].update(CollectionOriginal=1-r['Collection']['Original'])),
            ('host-runtime.json', lambda r: r['Protected'].pop()),
            ('host-runtime.json', lambda r: r['Switches'].pop()),
            ('guest-runtime.json', lambda r: next(x for x in r['FinalCopies'] if x['Name']=='CNG-A706-A.exe').update(SHA256='0'*64)),
            ('guest-runtime.json', lambda r: r['Stdout'].update(SHA256='0'*64)),
        )
        for name, change in changes:
            with self.subTest(file=name, mutation=changes.index((name, change))), tempfile.TemporaryDirectory() as tmp:
                dest = Path(tmp) / 'capture'
                shutil.copytree(original, dest, copy_function=shutil.copy2)
                path = dest / name
                data = json.loads(path.read_text(encoding='utf-8-sig'))
                change(data)
                path.unlink()
                path.write_text(json.dumps(data))
                with self.assertRaises((ValueError, KeyError, TypeError)):
                    review(dest)

    def test_raw_absence_rejects_despite_matching_transfer_metadata(self):
        original = Path(os.environ['A706_WFP_OUTER'])
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / 'capture'
            shutil.copytree(original, dest, copy_function=shutil.copy2)
            path = dest / 'a706-absence.txt'
            raw = path.read_bytes().replace(b'filters=2', b'filters=0')
            path.unlink()
            path.write_bytes(raw)
            metadata = dest / 'guest-runtime.json'
            value = json.loads(metadata.read_text(encoding='utf-8-sig'))
            import hashlib
            value['Absence'].update(Bytes=len(raw), SHA256=hashlib.sha256(raw).hexdigest().upper())
            metadata.unlink()
            metadata.write_text(json.dumps(value))
            with self.assertRaises(ValueError):
                review(dest)


if __name__ == '__main__':
    unittest.main()
