import json


def write_json(result, path):
    path.write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")