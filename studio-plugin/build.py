"""Bundle the local recorder and an explicitly reviewed membership rule for Studio."""
from argparse import ArgumentParser
from pathlib import Path


def bundle(rule: Path) -> str:
    here = Path(__file__).resolve().parent
    plugin = (here / "ArbiterPlugin.server.luau").read_text(encoding="utf-8")
    review = (here / "OptimizationReview.luau").read_text(encoding="utf-8")
    marker = "local optimizationRule: any = nil -- BUNDLE_RULE"
    if plugin.count(marker) != 1:
        raise ValueError("Missing or ambiguous rule insertion point")
    source = rule.read_text(encoding="utf-8")
    loaded = "local optimizationRule: any = (function()\n" + source + "\nend)()"
    return plugin.replace(marker, loaded) + "\n" + review


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("rule", type=Path, help="Reviewed local HierarchyMembership.luau")
    parser.add_argument("--output", type=Path, required=True, help="New .lua file outside the game")
    args = parser.parse_args()
    if args.output.suffix != ".lua":
        parser.error("Studio requires a .lua file")
    contents = bundle(args.rule)
    with args.output.open("xb") as dest:
        dest.write(contents.encode("utf-8"))
