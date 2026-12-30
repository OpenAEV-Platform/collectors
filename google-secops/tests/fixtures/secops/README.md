# Google SecOps test data

Shapes come from the discovery run on Filigran's instance (2026-12-07), redacted: ids, hosts and addresses are
made up, field names and nesting are the API's. Error bodies follow Google's error model (`google.rpc.Status`);
the permission named in the 403 is a placeholder until the tenant check confirms it.

- `search_submit.json`, `operation_*.json`, `searched_results_*.json`: `v1 :search`, its operation, and its pages.
- `detections/`: one detection per file, as a `searchedResults` row's `resultRow.detectionRecord.collection`.
  `forwarded_mde_alert.json` is a placeholder until the tenant check's MDE pass gives a forwarded alert's shape.
- `errors/`: one error body per status the client maps.
- `constants.json`: the instance, the console URL and the marker the detections carry.

Variants (IP address and host cases, identifier near misses, expectations) are built from these files by
`tests/factories.py`.
