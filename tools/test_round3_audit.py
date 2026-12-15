import io
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from round3_audit import audit, features, pcap_rows, threshold_alert


class AuditTests(unittest.TestCase):
    def test_constant_port_features(self):
        b = features([(i, 80, 10, 16) for i in range(20)])
        self.assertEqual(b, {'uniq_dport': .05, 'ent_dport': 0., 'payload': 1., 'probe_strict': 0.})

    def test_distinct_port_entropy(self):
        b = features([(i, i + 100, 0, 2) for i in range(20)])
        self.assertAlmostEqual(b['ent_dport'], 1.)
        self.assertEqual(b['uniq_dport'], 1.)

    def test_incomplete_block_rejected(self):
        with self.assertRaises(ValueError):
            features([(0, 80, 0, 16)])

    def test_invalid_pcap_rejected(self):
        with self.assertRaises(ValueError):
            pcap_rows(b'invalid', '192.0.2.1', '192.0.2.2')

    def test_repeated_port_no_alert(self):
        self.assertFalse(threshold_alert([(0, 80, 0, 16)] * 100, 10))

    def test_empty_capture_no_alert(self):
        self.assertFalse(threshold_alert([], 10))

    @unittest.skipUnless(os.getenv('GS_TEST_ARCHIVE'), 'local capture archive not supplied')
    def test_actual_archive(self):
        r = audit(os.environ['GS_TEST_ARCHIVE'])
        self.assertEqual(r['totals'], {'packets': 1976, 'eligible_tcp': 1031, 'complete_blocks': 50, 'tail_packets': 31})
        self.assertTrue(r['checksum_verified'])
        self.assertFalse(r['model_evaluated'])
        for row in r['captures']:
            for key in ('threshold_fast_alert', 'threshold_slow_alert'):
                self.assertEqual(row[key], row['label'] == 'scan')

    @unittest.skipUnless(os.getenv('GS_TEST_ARCHIVE'), 'local capture archive not supplied')
    def test_tampering_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'tampered.tar.gz'
            with tarfile.open(os.environ['GS_TEST_ARCHIVE'], 'r:gz') as source, tarfile.open(path, 'w:gz') as output:
                for member in source.getmembers():
                    if not member.isfile():
                        continue
                    data = source.extractfile(member).read()
                    if member.name.endswith('/standard_scan.pcap'):
                        data = data[:-1] + bytes([data[-1] ^ 1])
                    header = tarfile.TarInfo(member.name)
                    header.size = len(data)
                    output.addfile(header, io.BytesIO(data))
            with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                audit(path)


if __name__ == '__main__':
    unittest.main()
