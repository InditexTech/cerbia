from pathlib import Path


def write_graph(path: Path) -> Path:
    path.write_text(
        """name: cli-graph
loaders:
  - loader: cerbia.core.loaders.text.TextLoader
    init_args: {texts: [configured text]}
type: graph
threshold: 0.5
entry_node: '[bold]triage[/bold]'
nodes:
  - id: '[bold]triage[/bold]'
    scanners:
      - scanner: cerbia.core.scanners.canary.CanaryLeakScanner
        init_args: {canary_tokens: [GRAPH_TOKEN]}
    score_aggregator:
      score_aggregator: cerbia.core.score_aggregators.MaxScoreAggregator
    routes:
      - when:
          all:
            - score: {ge: 0}
        goto: inspect
  - id: inspect
    scanners:
      - scanner: cerbia.core.scanners.invisible_text.InvisibleTextScanner
    score_aggregator:
      score_aggregator: cerbia.core.score_aggregators.MaxScoreAggregator
""",
        encoding="utf-8",
    )
    return path


def write_history_graph(path: Path) -> Path:
    path.write_text(
        """name: cli-history-graph
loaders:
  - loader: cerbia.core.loaders.text.TextLoader
type: graph
threshold: 0.5
entry_node: triage
nodes:
  - id: triage
    scanners:
      - scanner: cerbia.core.scanners.canary.CanaryLeakScanner
        init_args:
          canary_tokens: [GRAPH_TOKEN]
          action: warn
          severity: low
    score_aggregator:
      score_aggregator: cerbia.core.score_aggregators.MaxScoreAggregator
    routes:
      - goto: inspect
  - id: inspect
    threshold: 0.5
    scanners:
      - scanner: cerbia.core.scanners.invisible_text.InvisibleTextScanner
    score_aggregator:
      score_aggregator: cerbia.core.score_aggregators.MaxScoreAggregator
    routes:
      - when:
          node: triage
          finding: {scanner_id: canary, risk_score: {ge: 1}}
        goto: review
  - id: review
    scanners:
      - scanner: cerbia.core.scanners.keyword.KeywordScanner
    score_aggregator:
      score_aggregator: cerbia.core.score_aggregators.MaxScoreAggregator
""",
        encoding="utf-8",
    )
    return path
