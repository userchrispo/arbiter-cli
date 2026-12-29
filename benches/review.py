"""Exercise the Studio edit flow with the membership rule and optional companion rules and a mock host."""
from argparse import ArgumentParser
from pathlib import Path
from subprocess import run
from sys import executable
from tempfile import TemporaryDirectory


def check(luau, rules, load):
    with TemporaryDirectory() as tmp:
        bundle = Path(tmp) / "Arbiter.lua"
        run([executable, "studio-plugin/build.py", *rules, *(["--load", load] if load else []), "--output", bundle], check=True)
        mock = Path("benches/profile_host.luau").read_text(encoding="utf-8")
        host = mock.split("-- INSERT ACTUAL PLUGIN HERE")[0]
        test = Path("benches/review_host.luau").read_text(encoding="utf-8")
        program = Path(tmp) / "review.luau"
        program.write_text(host + test.replace("-- INSERT BUNDLE HERE", bundle.read_text(encoding="utf-8")),
                           encoding="utf-8")
        run([luau, "-O2", program], check=True)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("rules", type=Path, nargs="+")
    parser.add_argument("--load", type=Path)
    parser.add_argument("--luau", default="luau")
    args = parser.parse_args()
    check(args.luau, args.rules, args.load)
