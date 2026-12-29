"""Compare release MCP transports on Linux. Run from the repository root."""
import argparse
import json
from pathlib import Path
from statistics import median, pstdev
import subprocess
import tempfile


PING = b'{"jsonrpc":"2.0","id":%d,"method":"ping"}'
MIB = 1024 * 1024


def measure(meter, binary, payload, count, error):
    run = subprocess.run(
        [meter, binary, 'mcp'], input=payload, capture_output=True, check=True, timeout=30
    )
    replies = run.stdout.splitlines()
    assert len(replies) == count + bool(error)
    if error:
        first = json.loads(replies.pop(0))
        assert first['id'] is None and first['error']['code'] == error
    for i, reply in enumerate(replies):
        assert json.loads(reply) == {'id': i, 'jsonrpc': '2.0', 'result': {}}
    return replies, tuple(map(float, run.stderr.split()))


def compare(args, meter):
    for case, payload, count, errors in [
        ('4096 pings', b''.join(PING % i + b'\n' for i in range(4096)), 4096, (None, None)),
        ('1 MiB ping', (PING % 0).ljust(MIB) + b'\n', 1, (None, None)),
        ('16 MiB malformed then ping', b'{'.ljust(16 * MIB) + b'\n' + (PING % 0) + b'\n',
         1, (-32700, -32000)),
    ]:
        samples = [[], []]
        reference = None
        for i in range(args.runs + 1):
            for j in (i % 2, 1 - i % 2):
                reply, stats = measure(meter, args.binaries[j], payload, count, errors[j])
                if reference is None:
                    reference = reply
                assert reply == reference
                if i:
                    samples[j].append(stats)
        print(case, 'wall_ms CPU_ms maxRSS_KiB (median, population SD)')
        for label, rows in zip(['before', 'after'], samples):
            print(label, *(f'{median(c):.3f} ({pstdev(c):.3f})' for c in zip(*rows)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binaries', nargs=2, type=Path)
    parser.add_argument('--runs', type=int, default=31)
    args = parser.parse_args()
    if args.runs < 1 or not __debug__:
        parser.error('use positive runs and enable Python assertions')
    with tempfile.TemporaryDirectory() as directory:
        meter = Path(directory) / 'measure'
        subprocess.run(['cc', 'benches/measure.c', '-o', meter], check=True)
        compare(args, meter)
