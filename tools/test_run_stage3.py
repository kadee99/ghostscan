import os
import unittest
import numpy as np
import pandas as pd
from run_stage3 import build_blocks, score_archive

class RunnerTests(unittest.TestCase):
    def test_blocks_and_labels(self):
        def traffic(source, port):
            return pd.DataFrame(dict(t=range(40), src=source, port=port, length=0, flags=2))
        a, b = build_blocks(traffic('a', 80), traffic('b', 80), {'a':'fixture'})
        self.assertEqual(len(a), 4)
        self.assertEqual(set(a.y), {0, 1})
        self.assertEqual(set(b.group), {'a'})
        self.assertEqual(set(b.y), {1})
        self.assertEqual(set(a.uniq_dport), {.05})
    @unittest.skipUnless(os.getenv('GS_TEST_ARCHIVE'), 'archive not supplied')
    def test_archive_integration(self):
        class FixtureModel:
            def predict_proba(self, frame):
                return np.tile([.8,.2], (len(frame),1))
        r = score_archive(os.environ['GS_TEST_ARCHIVE'], FixtureModel(), .5)
        self.assertEqual(r['inventory']['complete_blocks'], 50)
        self.assertEqual(len(r['captures']), 4)
        self.assertEqual(r['capture_metrics']['fn'], 2)
        self.assertEqual(r['unscorable'], 0)
