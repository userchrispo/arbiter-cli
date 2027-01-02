# Reviewing arbiter.toml

Arbiter reads one optional `arbiter.toml` at the root of a scanned directory, or beside an individual script, place or model. It does not search parent folders. Keep this file under review. An edit to it can change which findings appear in CI.

The default configuration needs no file. The equivalent explicit TOML is

```toml
sanitizers = []
conservation_invariants = []
```

- `sanitizers` accepts up to 256 names such as `Verify`, `Shop.Validate` or `Shop:Validate`. `custom_sanitizers` is an alias. Each name must use ASCII Luau identifiers separated by dots and an optional final method colon. Do not include parentheses.
- **Adding a sanitizer reduces coverage.** The existing scanner looks for the configured text followed by `(` anywhere in a script after comment stripping and skips ARB-001 and ARB-002 in that script. A suffix, string literal or unrelated handler can match. No argument validation or control flow is proven. Keep the list empty unless you have audited that scope. Prefer an individually reviewed expiring [waiver](cli.md#auditing-exceptions) for a single false positive.
- `conservation_invariants` accepts a string array. `conservation` is an alias. These values are carried in the project graph. The security scan does not enforce them.

Use one spelling per key. TOML comments and multiline arrays work. Bare unquoted names, incomplete arrays, unknown keys, duplicate keys or aliases, wrong element types and invalid sanitizer names now produce input errors. Earlier versions could ignore a typo or silently accept a broken file. Check existing comment and array handling before upgrading. Valid entries in previously misread arrays can now take effect.

Use a regular UTF-8 file of at most 64 KiB. Symlinks, directories, oversized files and read errors fail the load. A missing file still uses defaults. Run `arbiter scan src --require-scripts` after editing. Configuration errors exit 2, and MCP tools return an error instead of using cached findings. Replacing directories or links concurrently is outside the local trust model. Use a stable checkout in CI.

Rust users should call `try_load_arbiter_config` or `ProjectGraph::load` for error reporting. The existing infallible `load_arbiter_config` API returns an empty policy on invalid input.
