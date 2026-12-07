"""Run all repository suites; fail if any suite silently discovers no tests."""
import pathlib
import sys
import unittest


def main():
    root = pathlib.Path(__file__).resolve().parent
    suites = unittest.TestSuite()
    for relative in ('tests', 'ap5100-analysis', 'ap5100-analysis/deep'):
        directory = root / relative
        sys.path.insert(0, str(directory))
        suite = unittest.TestLoader().discover(str(directory))
        if not suite.countTestCases():
            raise RuntimeError('No tests discovered in ' + relative)
        suites.addTests(suite)
    result = unittest.TextTestRunner(verbosity=2).run(suites)
    return 0 if result.wasSuccessful() else 1


if __name__ == '__main__':
    sys.exit(main())
