"""Evaluate experiment evidence without conflating startup and interoperability."""
import argparse
import json
import pathlib
import sys


def met(report, requirement):
    if not isinstance(report, dict):
        return False
    if report.get('stage') == 'infrastructure_failed' or not report.get('original_firmware_code_executed'):
        return False
    if requirement == 'probe':
        return True
    if requirement == 'guest-stream':
        peers = report.get('processes', {})
        results = [peers.get(role, {}).get('guest_stream', {}) for role in ('ac', 'ap')]
        return (all(r.get('success') is True and r.get('bytes') == 32 for r in results)
                and isinstance(results[0].get('sha256'), str) and len(results[0]['sha256']) == 64
                and results[0]['sha256'] == results[1].get('sha256'))
    if requirement == 'ac-no-sigbus':
        process = report.get('processes', {}).get('ac', {})
        trace = process.get('trace', {})
        code = process.get('parent_returncode')
        normal_exit_or_live = code == 0 or (code is None and process.get('live_qemu_processes_at_deadline', 0) > 0)
        complete_trace = all(process.get(name, {}).get('discarded', 0) == 0
                             for name in ('trace_bytes', 'console_bytes'))
        return (normal_exit_or_live and complete_trace and not process.get('parent_signal')
                and not trace.get('sigbus', True) and not trace.get('sigsegv', True))
    stage = report.get('packets', {}).get('stage')
    if requirement == 'discovery':
        return stage == 'discovery_bidirectional' or report.get('packets', {}).get('discovery_bidirectional') is True
    if requirement == 'dtls-hello':
        return stage == 'dtls_hello_bidirectional'
    raise ValueError('Unknown experiment requirement')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=pathlib.Path)
    parser.add_argument('--require', choices=('probe', 'guest-stream', 'ac-no-sigbus', 'discovery', 'dtls-hello'), required=True)
    args = parser.parse_args()
    try:
        result = met(json.loads(args.report.read_text()), args.require)
    except (OSError, ValueError, TypeError):
        parser.error('Experiment report unavailable or invalid')
    return 0 if result else 1


if __name__ == '__main__':
    sys.exit(main())
