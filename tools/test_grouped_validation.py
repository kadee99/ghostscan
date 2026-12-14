import unittest
import numpy as np
import pandas as pd
from sklearn.tree import DecisionTreeClassifier
from grouped_validation import (FEATURES, evaluate_partition, grouped_outer, leave_tool_out, select_threshold)


def fixture():
    rows = []
    for label in (0, 1):
        for group in range(12):
            for block in range(3):
                rows.append(dict(zip(FEATURES, [float(label)] * 4), y=label,
                                 group=f'{label}-{group}', tool=('a' if group < 6 else 'b') if label else 'benign'))
    return pd.DataFrame(rows)


class GroupTests(unittest.TestCase):
    def test_fpr_constraint(self):
        th, feasible = select_threshold([0, 0, 1, 1], [.1, .2, .7, .8])
        self.assertTrue(feasible)
        self.assertGreater(th, .2)
        self.assertLessEqual(th, .7)

    def test_infeasible_fallback(self):
        th, feasible = select_threshold([0, 1], [1., 1.])
        self.assertFalse(feasible)
        self.assertGreater(th, 1.)

    def test_group_overlap_rejected(self):
        data = fixture()
        with self.assertRaisesRegex(ValueError, 'source leakage'):
            evaluate_partition(data, data, data.iloc[:0], folds=2)

    def test_nested_cv(self):
        data = fixture()
        results = grouped_outer(data, data[data.y == 1], lambda: DecisionTreeClassifier(random_state=42), outer=3, inner=2)
        self.assertEqual(len(results), 3)
        self.assertTrue(all(x['f1'] == 1. and x['fpr'] == 0. for x in results))

    def test_loto(self):
        data = fixture()
        result = leave_tool_out(data, data[data.y == 1], 'a', {'0-0', '0-1'}, lambda: DecisionTreeClassifier(random_state=42), inner=2)
        self.assertEqual(result['tp'], 18)
        self.assertEqual(result['tn'], 6)


if __name__ == '__main__':
    unittest.main()
