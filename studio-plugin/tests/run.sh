#!/usr/bin/env bash
# Runs the Studio plugin against mock-studio.luau in the stock `luau` interpreter.
#
# Usage: studio-plugin/tests/run.sh [path/to/luau]
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
luau="${1:-luau}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# One chunk: the mock module, the plugin wrapped in a loader that takes the
# Roblox globals as parameters, then the tests.
{
	echo "local Mock = (function()"
	cat "$here/mock-studio.luau"
	echo "end)()"
	echo "local function loadPlugin(game, workspace, plugin, task, Instance, Enum, DockWidgetPluginGuiInfo, UDim2, Color3, UDim)"
	tail -n +2 "$here/../ArbiterPlugin.server.luau"
	echo "end"
	cat "$here/plugin.test.luau"
} > "$work/plugin-tests.luau"

"$luau" "$work/plugin-tests.luau"
