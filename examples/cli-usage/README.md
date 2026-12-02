# CLI usage

The simple and cascade examples share their built-in loaders, preprocessors,
scanner order, and scanner options. The graph example uses the same built-in
preprocessor with different scanners; its history-routing behavior is described
separately below.
Install the CLI extra before running these commands.

- [simple.cerbia.yaml](simple.cerbia.yaml) is the original configuration,
  renamed without changing its contents. It runs all six scanners with
  `fail_fast: false` and the default simple-gate threshold.
- [cascade.cerbia.yaml](cascade.cerbia.yaml) splits those scanners into `text`
  (invisible text, keywords, prompt injection) and `secrets-and-urls`
  (secrets, malicious URLs, URL allowlist). Each stage uses `MaxScoreAggregator`;
  inputs, preprocessing, and `on_scanner_error: block` are configured at the root.
  Its first input intentionally differs from the simple example to demonstrate
  a defer followed by a second-stage block; the second input is unchanged.
- [graph.cerbia.yaml](graph.cerbia.yaml) routes one path through `triage`,
  `review`, and, for the canary input, `invisible-text`. Its triage route combines
  a local score range with a historical raw-risk check for scanner ID `canary`,
  after speculative decoding preprocessing.

From this directory:

```bash
# Validate the simple, cascade, and graph configurations.
uv run --no-sync cerbia validate simple.cerbia.yaml
uv run --no-sync cerbia validate cascade.cerbia.yaml
uv run --no-sync cerbia validate graph.cerbia.yaml

# Scan the configured inputs (includes an unsafe value).
uv run --no-sync cerbia scan --config simple.cerbia.yaml
uv run --no-sync cerbia scan --config cascade.cerbia.yaml
uv run --no-sync cerbia scan --config graph.cerbia.yaml

# Replace the configured loaders with safe inline text.
uv run --no-sync cerbia scan --config simple.cerbia.yaml --text "A short message"
uv run --no-sync cerbia scan --config cascade.cerbia.yaml --text "A short message"
uv run --no-sync cerbia scan --config graph.cerbia.yaml --text "A short message"
```

All three validations and safe inline scans exit `0`; all three configured-input scans
exit `1` because each fixture includes an unsafe value. These built-in components
run locally without API or model calls.

The first cascade input contains one YAML-escaped zero-width space (`\u200b`)
and the synthetic URL `http://outside.example.invalid/telemetry`. The real
`InvisibleTextScanner` produces a text-stage score of `0.20`, so the entry
defers. The URL is outside the configured allowlist: `UrlAllowListScanner`
then produces a severity-weighted second-stage score of `0.7125` and blocks.
No URL is fetched. The second input blocks in `text` and does not reach
`secrets-and-urls`. The safe inline override still allows at text score `0.00`.

The cascade's root `threshold: 0.5` and first-stage `defer_above: 0.1` are
illustrative, **not calibrated security thresholds**. Both stages inherit `0.5`.
The `text` stage blocks above `0.5`, defers to `secrets-and-urls` when its score
is above `0.1` and at most `0.5`, and allows at or below `0.1`. The final stage
has no `defer_above`: it blocks above `0.5`, otherwise allows. Each stage scores
only its own findings, not earlier stages' findings.

**Early allow skips the second-stage secret and URL checks.** A URL-only or
secret-only input with a low text-stage score can therefore be allowed by the
cascade even when the simple configuration blocks it. An early text-stage block
also prevents the second stage from running. This demonstrates cascade routing,
not equivalent protection to the simple configuration.

The graph's root threshold is `0.5`, inherited by nodes unless a node overrides
it. `triage` uses `0.3`. A clean input has no canary match, scores `0.0`, and
allows without running other nodes. A canary-only input produces a BLOCK finding
with raw risk `1.0`; LOW severity weights it to a local score of `0.25`, below
the threshold. The triage route requires both `0.2 <= score < 0.3` and the
canary finding's raw risk to be at least `1.0`; it sends the entry to `review`,
whose historical canary check sends it to `invisible-text` for extra checks.
Here, `score` means the current node's local, severity-weighted BLOCK aggregate;
`finding.risk_score` means the scanner's raw risk before severity weighting.
The combined canary and keyword input also reaches `review`, where
`KeywordScanner` produces a local severity-weighted BLOCK score of `0.7125`,
above `0.5`, so the node blocks before its route is checked. Raw finding risk
selects routes but does not replace the threshold decision.

Route finding filters support only exact `scanner_id` and raw `risk_score`,
with at least one required. `action` and `severity` remain scanner settings and
finding metadata; they are not accepted as route filters.

Every reached node must have an explicit threshold or inherit one from the
root; a node-level threshold overrides the root, including `0.0`. After a node
passes its threshold, routes are checked in order and the first matching route
may `goto` another node. Routes cannot allow or block directly. If no route
matches, or the node has no routes, it allows. A node whose local BLOCK score
exceeds its threshold blocks before route selection, so its routes are not
evaluated. Unreached nodes and their checks do not run. Graph paths are
single-path DAGs, not fan-out or parallel execution. Ancestor evidence can be
missing on a selected path and then does not match; use `visited: false` to
check explicitly for absence. Graph history does not combine node scores or
findings. CLI `--threshold` can override the root default, while node thresholds
take precedence. CLI `--text` and `--file` values replace configured loaders,
as in the other examples.

See the [CLI reference](https://inditextech.github.io/cerbia/latest/main/cli/)
and [configuration guide](https://inditextech.github.io/cerbia/latest/main/configuration/) for general options.
