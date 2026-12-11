#!/usr/bin/env bash
# Type-checks the Studio plugin against Roblox's own API with luau-lsp and its
# Roblox definitions (globalTypes.PluginSecurity.d.luau, plugin security level).
# Unlike check.sh this uses the real class and service types, not the stubs in
# roblox-shim.luau.
#
# Usage: studio-plugin/typecheck/check-roblox.sh path/to/luau-lsp path/to/globalTypes.PluginSecurity.d.luau
#
# Any diagnostic fails the check, lint warnings such as DeprecatedApi included.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
plugin="$here/../ArbiterPlugin.server.luau"
lsp="${1:?path to luau-lsp}"
defs="${2:?path to globalTypes.PluginSecurity.d.luau}"

status=0
# luau-lsp turns on every Luau flag by default; --no-flags-enabled checks with
# Luau's own flag defaults instead, so the plugin must pass both.
for mode in "all-flags" "no-flags"; do
	args=(analyze --platform=roblox "--definitions=@roblox=$defs")
	if [ "$mode" = "no-flags" ]; then
		args+=(--no-flags-enabled)
	fi
	echo "luau-lsp analyze ($mode)"
	out="$("$lsp" "${args[@]}" "$plugin" 2>&1)" || status=1
	diagnostics="$(printf '%s\n' "$out" | grep -v '^\[INFO\]' || true)"
	if [ -n "$diagnostics" ]; then
		printf '%s\n' "$diagnostics"
		status=1
	fi
done
exit "$status"
