"""Build one local Roblox Studio plugin from the included kit or selected modules."""
from argparse import ArgumentParser
from pathlib import Path

HERE = Path(__file__).resolve().parent
FULL_RULES = ("HierarchyMembership", "TextWork", "TableWork", "WorldWork", "UniqueWork")


def bundle(*rules: Path, load=None) -> str:
    plugin = (HERE / "ArbiterPlugin.server.luau").read_text(encoding="utf-8")
    review = (HERE / "OptimizationReview.luau").read_text(encoding="utf-8")
    marker = "local optimizationRule: any = nil -- BUNDLE_RULE"
    if plugin.count(marker) != 1 or not 1 <= len(rules) <= 8:
        raise ValueError("Expected one marker and one to eight reviewed rules")
    if len({path.resolve() for path in rules}) != len(rules):
        raise ValueError("Cannot bundle duplicate modules")
    if load:
        sampler = "local loadModule: any = (function()\n" + load.read_text(encoding="utf-8") + "\nend)()"
        meter = "local loadModule: any = nil -- BUNDLE_LOAD"
        if plugin.count(meter) != 1:
            raise ValueError("Unrecognized load module marker")
        plugin = plugin.replace(meter, sampler)
    modules = ["(function()\n" + path.read_text(encoding="utf-8") + "\nend)()," for path in rules]
    loaded = "local optimizationRule: any = {\n" + "\n".join(modules) + "\n}"
    return plugin.replace(marker, loaded) + "\n" + review


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--full", action="store_true", help="Include the five bundled rules and Game activity")
    parser.add_argument("rule", type=Path, nargs="*", help="Instead of --full, list local rules in review order")
    parser.add_argument("--output", type=Path, required=True, help="New .lua file outside the game")
    parser.add_argument("--load", type=Path, help="Optional reviewed PlaytestLoad.luau sampler")
    args = parser.parse_args()
    if args.output.suffix != ".lua":
        parser.error("Studio requires a .lua file")
    if args.full:
        if args.rule or args.load:
            parser.error("Use --full on its own without rule paths or --load")
        args.rule = [HERE / (name + ".luau") for name in FULL_RULES]
        args.load = HERE / "PlaytestLoad.luau"
    elif not args.rule:
        parser.error("Use --full or supply at least one reviewed rule")
    try:
        contents = bundle(*args.rule, load=args.load)
        with args.output.open("xb") as dest:
            dest.write(contents.encode("utf-8"))
    except FileExistsError:
        parser.error(f"{args.output} already exists. Choose a new file or move the old copy first.")
    except (OSError, ValueError) as error:
        parser.error(str(error))
