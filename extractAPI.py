import json
import os
import argparse

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}

MEANINGFUL_FORMATS = {
    "int32", "int64", "date", "date-time", "uuid", "email",
    "byte", "binary", "decimal", "float", "double", "password",
}

DEFAULT_CONTEXT_BUDGET_TOKENS = 5000
SECURITY_FIELD_TERMS = (
    "admin", "role", "permission", "privilege", "owner", "user", "tenant", "org",
    "account", "balance", "amount", "price", "cost", "limit", "credit", "payment",
    "state", "status", "workflow", "verify", "verified", "token", "secret", "key",
    "password", "active", "enabled", "deleted", "approved", "audit", "createdby",
    "updatedby", "version", "id",
)


def estimate_tokens(text):
    """Conservative character-based estimate; exact counts depend on provider/model tokenizer."""
    return int(len(text) / 2.5 + 0.999)


def _field_priority(field):
    name = "".join(c for c in field.get("path", field.get("name", "")).lower() if c.isalnum())
    score = sum(2 if term == "id" else 10 for term in SECURITY_FIELD_TERMS if term in name)
    if field.get("readOnly"):
        score += 8
    if field.get("writeOnly"):
        score += 5
    return score


def _trim_fields(container, limit):
    if not isinstance(container, dict) or not isinstance(container.get("fields"), list):
        return
    fields = container["fields"]
    if len(fields) > limit:
        selected = sorted(enumerate(fields), key=lambda item: (-_field_priority(item[1]), item[0]))[:limit]
        container["fields"] = [field for _, field in sorted(selected)]


def _trim_endpoint_fields(api, limit):
    if len(api.get("params", [])) > limit:
        params = api["params"]
        selected = sorted(enumerate(params), key=lambda item: (-_field_priority(item[1]), item[0]))[:limit]
        api["params"] = [param for _, param in sorted(selected)]
    _trim_fields(api.get("requestBody"), limit)
    for response in api.get("responseBody", []):
        _trim_fields(response, limit)


def _endpoint_priority(api):
    score = {"POST": 30, "PUT": 30, "PATCH": 30, "DELETE": 10}.get(api.get("method"), 0)
    if api.get("requestBody"):
        score += 20
    if api.get("responseBody"):
        score += 10
    return score


def reduce_for_context(apis, budget_tokens=DEFAULT_CONTEXT_BUDGET_TOKENS):
    """Progressively compact API summaries while retaining endpoint paths and methods."""
    budget = max(1, int(budget_tokens))
    original = json.dumps(apis, ensure_ascii=False, separators=(",", ":"))
    original_tokens = estimate_tokens(original)
    if original_tokens <= budget:
        return apis, original_tokens, original_tokens, 0, "Giữ nguyên: đầu vào nằm trong ngân sách."

    data = json.loads(original)
    for api in data:
        api.pop("auth", None)
        for param in api.get("params", []):
            param.pop("description", None)
        body = api.get("requestBody", {})
        body.pop("src", None)
        body.pop("mediaType", None)
        for response in api.get("responseBody", []):
            response.pop("src", None)
            response.pop("mediaType", None)
    current_tokens = estimate_tokens(json.dumps(data, ensure_ascii=False, separators=(",", ":")))
    if current_tokens <= budget:
        return data, original_tokens, current_tokens, 1, "Mức 1: bỏ auth, description và metadata phụ (src/mediaType)."

    for api in data:
        _trim_endpoint_fields(api, 16)
    current_tokens = estimate_tokens(json.dumps(data, ensure_ascii=False, separators=(",", ":")))
    if current_tokens <= budget:
        return data, original_tokens, current_tokens, 2, "Mức 2: tối đa 16 field/schema; ưu tiên field nhạy cảm và cờ readOnly/writeOnly."

    for api in data:
        _trim_endpoint_fields(api, 6)
    current_tokens = estimate_tokens(json.dumps(data, ensure_ascii=False, separators=(",", ":")))
    if current_tokens <= budget:
        return data, original_tokens, current_tokens, 3, "Mức 3: tối đa 6 field/schema; ưu tiên field nhạy cảm và cờ readOnly/writeOnly."

    ranked = sorted(enumerate(data), key=lambda item: (-_endpoint_priority(item[1]), item[0]))
    selected = []
    for _, api in ranked:
        candidate = selected + [api]
        candidate_tokens = estimate_tokens(json.dumps(candidate, ensure_ascii=False, separators=(",", ":")))
        if candidate_tokens <= budget:
            selected.append(api)
    current_tokens = estimate_tokens(json.dumps(selected, ensure_ascii=False, separators=(",", ":")))
    omitted = len(data) - len(selected)
    return selected, original_tokens, current_tokens, 4, f"Mức 4: ưu tiên endpoint ghi/có schema; bỏ {omitted} endpoint để vừa ngân sách."


def load_spec(path):
    with open(path, "r", encoding="utf-8") as f:
        content = f.read()
    if path.lower().endswith((".yaml", ".yml")):
        if not HAS_YAML:
            raise RuntimeError("Can 'pip install pyyaml' de doc file YAML.")
        return yaml.safe_load(content)
    return json.loads(content)


def resolve_ref(spec, ref):
    """Resolve mot local $ref dang '#/a/b/c' -> tra ve dict object."""
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return {}
    node = spec
    for p in ref.lstrip("#/").split("/"):
        node = node.get(p, {}) if isinstance(node, dict) else {}
    return node


# ---------------------------------------------------------------------------
# 1) Rut gon SCHEMA -> cay trung gian co giu readOnly / writeOnly
# ---------------------------------------------------------------------------

def simplify_schema(spec, schema, _depth=0, _seen=None):
    """Tra ve node trung gian:
       object  -> {"type":"object","properties":{name:{"required","readOnly",
                    "writeOnly","node":<subnode>}}}
       array   -> {"type":"array","items":<subnode>}
       khac    -> {"type":..,"format":..,"enum":..,"readOnly":..,"writeOnly":..}
    """
    _seen = _seen or set()
    if not isinstance(schema, dict) or _depth > 6:
        return None

    if "$ref" in schema:
        ref = schema["$ref"]
        if ref in _seen:
            return None
        resolved = resolve_ref(spec, ref)
        return simplify_schema(spec, resolved, _depth + 1, _seen | {ref})

    # ho tro allOf don gian (gop field cua cac schema con lai)
    if "allOf" in schema and isinstance(schema["allOf"], list):
        merged_props = {}
        merged_required = set(schema.get("required", []))
        for sub in schema["allOf"]:
            sub_node = simplify_schema(spec, sub, _depth + 1, _seen)
            if isinstance(sub_node, dict) and sub_node.get("type") == "object":
                merged_props.update(sub_node.get("properties", {}))
        return {"type": "object", "properties": merged_props} if merged_props else None

    schema_type = schema.get("type")

    if schema_type == "object" or "properties" in schema:
        props = schema.get("properties", {})
        required = set(schema.get("required", []))
        properties = {}
        for name, sub in props.items():
            sub = sub if isinstance(sub, dict) else {}
            properties[name] = {
                "required": name in required,
                "readOnly": bool(sub.get("readOnly")),
                "writeOnly": bool(sub.get("writeOnly")),
                "node": simplify_schema(spec, sub, _depth + 1, _seen),
            }
        return {"type": "object", "properties": properties}

    if schema_type == "array":
        return {"type": "array", "items": simplify_schema(spec, schema.get("items", {}), _depth + 1, _seen)}

    result = {"type": schema_type or "any"}
    if "format" in schema:
        result["format"] = schema["format"]
    if "enum" in schema:
        result["enum"] = schema["enum"]
    if schema.get("readOnly"):
        result["readOnly"] = True
    if schema.get("writeOnly"):
        result["writeOnly"] = True
    return result


def _type_label(node):
    if not isinstance(node, dict):
        return "any"
    t = node.get("type", "any")
    if t == "array":
        return f"[{_type_label(node.get('items'))}]"
    if t == "object":
        return "object"
    label = t
    fmt = node.get("format")
    if fmt in MEANINGFUL_FORMATS:
        label = f"{label}({fmt})"
    if node.get("enum"):
        vals = ",".join(str(x) for x in node["enum"][:8])
        label = f"{label}[enum:{vals}]"
    return label


def flatten_fields(node, prefix="", _depth=0, _max_depth=4, _out=None):
    """Bien cay trung gian object thanh danh sach field phang (dot-path),
    moi field mang du required/readOnly/writeOnly/type de phuc vu mass
    assignment testing. Field trung gian kieu object khong duoc liet ke
    rieng (chi liet ke la scalar/array/leaf), array cua object se duyet
    tiep vao items voi hau to '[]'."""
    out = [] if _out is None else _out
    if not isinstance(node, dict) or _depth > _max_depth:
        return out

    if node.get("type") == "object":
        for name, meta in node.get("properties", {}).items():
            sub = meta.get("node")
            path = f"{prefix}{name}"
            if isinstance(sub, dict) and sub.get("type") == "object":
                flatten_fields(sub, prefix=path + ".", _depth=_depth + 1, _max_depth=_max_depth, _out=out)
            elif isinstance(sub, dict) and sub.get("type") == "array" and isinstance(sub.get("items"), dict) and sub["items"].get("type") == "object":
                flatten_fields(sub["items"], prefix=path + "[].", _depth=_depth + 1, _max_depth=_max_depth, _out=out)
                out.append({
                    "path": path + "[]",
                    "required": meta.get("required", False),
                    "readOnly": meta.get("readOnly", False),
                    "writeOnly": meta.get("writeOnly", False),
                    "type": "array",
                })
            else:
                entry = {
                    "path": path,
                    "required": meta.get("required", False),
                    "readOnly": meta.get("readOnly", False),
                    "writeOnly": meta.get("writeOnly", False),
                    "type": _type_label(sub),
                }
                out.append(entry)
    return out


def _compact_field(entry):
    """Bo cac key False/rong de output gon nhat co the."""
    compact = {"path": entry["path"], "type": entry["type"]}
    if entry.get("required"):
        compact["required"] = True
    if entry.get("readOnly"):
        compact["readOnly"] = True
    if entry.get("writeOnly"):
        compact["writeOnly"] = True
    return compact


# ---------------------------------------------------------------------------
# 2) Suy luan field tu du lieu EXAMPLE (fallback khi spec khong co schema)
# ---------------------------------------------------------------------------

def _py_type_name(value):
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return "any"


def flatten_example(example, prefix="", _depth=0, _max_depth=4, _out=None):
    out = [] if _out is None else _out
    if _depth > _max_depth:
        return out
    if isinstance(example, dict):
        for key, val in example.items():
            path = f"{prefix}{key}"
            if isinstance(val, dict):
                flatten_example(val, prefix=path + ".", _depth=_depth + 1, _max_depth=_max_depth, _out=out)
            elif isinstance(val, list) and val and isinstance(val[0], dict):
                flatten_example(val[0], prefix=path + "[].", _depth=_depth + 1, _max_depth=_max_depth, _out=out)
            else:
                out.append({"path": path, "type": _py_type_name(val)})
    return out


# ---------------------------------------------------------------------------
# 3) Gop schema + example -> danh sach field phang cho 1 body
# ---------------------------------------------------------------------------

def build_body_fields(spec, media_obj):
    """Tra ve (fields:list[dict], src) - uu tien schema chinh thuc, fallback example."""
    raw_schema = media_obj.get("schema")
    if raw_schema:
        simplified = simplify_schema(spec, raw_schema)
        if simplified and simplified.get("type") == "object":
            fields = flatten_fields(simplified)
            if fields:
                return fields, "schema"
        elif simplified:
            # body la scalar/array o top-level, khong co field ten -> bo qua
            return None, None

    example = media_obj.get("example")
    if example is None and media_obj.get("examples"):
        first = next(iter(media_obj["examples"].values()), {})
        example = first.get("value") if isinstance(first, dict) else first

    if isinstance(example, dict):
        fields = flatten_example(example)
        if fields:
            return fields, "example"

    return None, None


def extract_parameters(spec, operation, path_item):
    """Tham so path/query/header (khong gom body), dang gon - giu lai vi
    param nhu id trong path/query cung co the la muc tieu (vd: userId=1 vs
    userId=2 - IDOR di kem mass assignment)."""
    params = []
    all_params = (path_item.get("parameters") or []) + (operation.get("parameters") or [])

    for p in all_params:
        if "$ref" in p:
            p = resolve_ref(spec, p["$ref"])
        if p.get("in") == "body":
            continue  # xu ly rieng trong extract_request_body (swagger2)

        entry = {"name": p.get("name"), "in": p.get("in")}
        if p.get("required"):
            entry["required"] = True

        if "type" in p:  # Swagger 2.0
            fake_schema = {"type": p["type"], "format": p.get("format"), "enum": p.get("enum")}
            entry["type"] = _type_label(fake_schema)
        elif "schema" in p:  # OpenAPI 3.0
            simplified = simplify_schema(spec, p["schema"])
            entry["type"] = _type_label(simplified)

        params.append(entry)

    return params


def extract_request_body(spec, operation, path_item):
    """Gop body cua Swagger2 (param in:body) va OpenAPI3 (requestBody).
    Tra ve list field phang [{path,required,readOnly,writeOnly,type}]."""
    all_params = (path_item.get("parameters") or []) + (operation.get("parameters") or [])
    for p in all_params:
        if "$ref" in p:
            p = resolve_ref(spec, p["$ref"])
        if p.get("in") == "body":
            fields, src = build_body_fields(spec, {"schema": p.get("schema", {})})
            if fields is None:
                return None
            result = {"fields": [_compact_field(f) for f in fields]}
            if src == "example":
                result["src"] = "example"
            return result

    request_body = operation.get("requestBody")
    if not request_body:
        return None
    if "$ref" in request_body:
        request_body = resolve_ref(spec, request_body["$ref"])

    content = request_body.get("content", {})
    for media_type, media_obj in content.items():
        fields, src = build_body_fields(spec, media_obj)
        if fields is None:
            continue
        result = {"fields": [_compact_field(f) for f in fields]}
        if request_body.get("required"):
            result["required"] = True
        if len(content) > 1:
            result["mediaType"] = media_type
        if src == "example":
            result["src"] = "example"
        return result
    return None


def extract_response_bodies(spec, operation):
    """Lay TAT CA response 2xx co schema field (khong chi 1 cai dau tien).
    Field "an" phuc vu mass assignment co the chi xuat hien o 1 trong nhieu
    response cua cung API (vd 200 GET tra ve day du nhung 201 POST tra ve
    it hon), nen giu ca doi de LLM tu doi chieu. Bo qua toan bo 3xx/4xx/5xx
    va response khong co body (khong can cho kiem thu mass assignment)."""
    responses = operation.get("responses") or {}
    result = []
    for status in sorted(responses.keys()):
        if not str(status).startswith("2"):
            continue
        resp = responses[status]
        if "$ref" in resp:
            resp = resolve_ref(spec, resp["$ref"])
        content = resp.get("content", {})
        for media_obj in content.values():
            fields, src = build_body_fields(spec, media_obj)
            if fields is not None:
                entry = {"status": str(status), "fields": [_compact_field(f) for f in fields]}
                if src == "example":
                    entry["src"] = "example"
                result.append(entry)
                break  # 1 media type dai dien cho status nay la du
    return result or None


def extract_auth(operation, path_item, spec):
    """Ten cac security scheme ap dung cho operation (rong = ke thua global /
    khong yeu cau auth). Giup LLM viet test 'user thuong vs admin field'."""
    sec = operation.get("security", path_item.get("security"))
    if sec is None:
        sec = spec.get("security")
    if not sec:
        return None
    names = []
    for item in sec:
        if isinstance(item, dict):
            names.extend(item.keys())
    return sorted(set(names)) or None


# ---------------------------------------------------------------------------
# 4) Duyet toan bo spec
# ---------------------------------------------------------------------------

def extract_apis(spec):
    apis = []
    for path, path_item in (spec.get("paths") or {}).items():
        if not isinstance(path_item, dict):
            continue
        for method, operation in path_item.items():
            if method.lower() not in HTTP_METHODS or not isinstance(operation, dict):
                continue

            request_body = extract_request_body(spec, operation, path_item)
            response_bodies = extract_response_bodies(spec, operation)

            # Giu lai TAT CA API (khong bo qua cai nao), ke ca khi khong co
            # request body / response schema - chi loai bo cac truong khong
            # lien quan ben trong tung entry. Khong tu tinh san diff/hints:
            # LLM se doc requestBody + responseBody cua TOAN BO API trong
            # file de tu doi chieu tim field injection cho mass assignment.
            api_entry = {"method": method.upper(), "path": path}

            auth = extract_auth(operation, path_item, spec)
            if auth:
                api_entry["auth"] = auth

            params = extract_parameters(spec, operation, path_item)
            if params:
                api_entry["params"] = params

            if request_body:
                api_entry["requestBody"] = request_body

            if response_bodies:
                api_entry["responseBody"] = response_bodies

            apis.append(api_entry)
    return apis


def main():
    parser = argparse.ArgumentParser(
        description="Rut trich thong tin OpenAPI/Swagger phuc vu sinh test mass assignment."
    )
    parser.add_argument("-i", "--input", default="/home/VANMD/Documents/Duan/datasetAt/python/data/Fitness API-swagger.json", help="Duong dan file spec OpenAPI/Swagger (.json/.yaml/.yml)")
    parser.add_argument("-o", "--output", default="output/fitness_extract3.json", help="Duong dan file JSON ket qua")
    parser.add_argument("--context-budget", type=int, default=DEFAULT_CONTEXT_BUDGET_TOKENS,
                        help="Ngan sach token uoc tinh cho danh sach API (mac dinh: 5000)")
    args = parser.parse_args()

    spec = load_spec(args.input)
    apis, original_tokens, final_tokens, tier, note = reduce_for_context(
        extract_apis(spec), args.context_budget
    )

    result = {
        "info": {
            "title": spec.get("info", {}).get("title"),
            "version": spec.get("info", {}).get("version"),
        },
        "totalApis": len(apis),
        "apis": apis,
    }

    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, separators=(",", ":"))
    print(f"Extraction: {note} estimatedTokens={original_tokens} -> {final_tokens} tier={tier}")
    print(f"Da xuat {len(apis)} API vao: {args.output}")


if __name__ == "__main__":
    main()
