#!/usr/bin/env bash
# Type-checks the Studio plugin with the stock luau-analyze binary.
#
# Usage: studio-plugin/typecheck/check.sh [path/to/luau-analyze]
#
# luau-analyze has no Roblox type definitions, so this script builds a copy of
# the plugin whose first line (`--!strict`) is replaced by roblox-shim.luau
# joined onto one line. Every other line keeps its number, so reported
# positions match the real file.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
plugin="$here/../ArbiterPlugin.server.luau"
shim="$here/roblox-shim.luau"
analyze="${1:-luau-analyze}"

if [ "$(head -n 1 "$plugin" | tr -d '\r')" != "--!strict" ]; then
	echo "ArbiterPlugin.server.luau must start with --!strict" >&2
	exit 1
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
checked="$work/ArbiterPlugin.server.luau"

{
	# Drop comment lines, join the rest with spaces.
	grep -v '^[[:space:]]*--' "$shim" | tr '\r\n\t' '   '
	echo
	tail -n +2 "$plugin"
} > "$checked"

# Errors in the joined shim would all point at line 1, so check it on its own first.
# The trailing print marks the stub globals as used for the unused-local lint.
{
	cat "$shim"
	echo "print(game, workspace, plugin, task, Instance, Enum, DockWidgetPluginGuiInfo, UDim2, Color3, UDim)"
} > "$work/roblox-shim.luau"
if ! (cd "$work" && "$analyze" --mode=strict "roblox-shim.luau" && "$analyze" --mode=strict --solver=old "roblox-shim.luau"); then
	echo "roblox-shim.luau has errors" >&2
	exit 1
fi

# Studio users may be on either type solver, so the plugin must pass both.
cd "$work"
status=0
for solver in new old; do
	echo "luau-analyze --solver=$solver"
	if ! "$analyze" --mode=strict --solver="$solver" "ArbiterPlugin.server.luau"; then
		status=1
	fi
done
exit "$status"
