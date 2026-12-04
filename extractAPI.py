<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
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

<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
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

<<<<<<< HEAD
=======
=======
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0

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
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
    parser.add_argument("-i", "--input", default="/home/VANMD/Documents/Duan/datasetAt/python/data/Fitness API-swagger.json", help="Duong dan file spec OpenAPI/Swagger (.json/.yaml/.yml)")
    parser.add_argument("-o", "--output", default="output/fitness_extract3.json", help="Duong dan file JSON ket qua")
    parser.add_argument("--context-budget", type=int, default=DEFAULT_CONTEXT_BUDGET_TOKENS,
                        help="Ngan sach token uoc tinh cho danh sach API (mac dinh: 5000)")
    args = parser.parse_args()

    spec = load_spec(args.input)
    apis, original_tokens, final_tokens, tier, note = reduce_for_context(
        extract_apis(spec), args.context_budget
    )
<<<<<<< HEAD
=======
=======
    parser.add_argument("-i", "--input", default="../openAPI/openAPI_petstore.json", help="Duong dan file spec OpenAPI/Swagger (.json/.yaml/.yml)")
    parser.add_argument("-o", "--output", default="output/petstore_extract3.json", help="Duong dan file JSON ket qua")
    args = parser.parse_args()

    spec = load_spec(args.input)
    apis = extract_apis(spec)
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0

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
<<<<<<< HEAD
=======
<<<<<<< HEAD
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
        json.dump(result, f, ensure_ascii=False, separators=(",", ":"))
    print(f"Extraction: {note} estimatedTokens={original_tokens} -> {final_tokens} tier={tier}")
    print(f"Da xuat {len(apis)} API vao: {args.output}")


if __name__ == "__main__":
    main()
<<<<<<< HEAD
=======
=======
        json.dump(result, f, ensure_ascii=False, indent=1)
    print(f"Da xuat toan bo {len(apis)} API (khong bo sot) vao: {args.output}")
=======
#!/usr/bin/env python3
"""
extract_openapi_params.py

Đọc một file OpenAPI (v3) dạng JSON, duyệt qua toàn bộ paths/methods,
trích xuất thông tin từng API (endpoint) cùng danh sách tham số
(path/query/header/cookie/body) kèm giá trị mẫu (example), rồi ghi
kết quả ra một file JSON tổng hợp, dễ đọc và dễ dùng cho việc test API.

Cách dùng:
    python3 extract_openapi_params.py <input_openapi.json> <output.json>

Nếu không truyền tham số, mặc định sẽ dùng:
    input  = openapi_vampi.json
    output = api_parameters_output.json
"""

import json
import sys
from pathlib import Path


def get_example_for_schema(schema: dict, components: dict = None):
    """
    Lấy giá trị mẫu (example) cho một schema.
    Ưu tiên: example > enum[0] > default > giá trị mặc định theo type.
    Nếu schema là $ref thì resolve trước (trường hợp file có components/schemas).
    """
    if not schema:
        return None

    # Resolve $ref nếu có (một số OpenAPI spec dùng $ref tới #/components/schemas/...)
    if "$ref" in schema and components:
        ref_path = schema["$ref"].lstrip("#/").split("/")
        node = components
        try:
            for key in ref_path[1:]:  # bỏ "components"
                node = node[key]
            schema = node
        except (KeyError, TypeError):
            return None

    if "example" in schema:
        return schema["example"]

    if "enum" in schema and schema["enum"]:
        return schema["enum"][0]

    if "default" in schema:
        return schema["default"]

    schema_type = schema.get("type")

    # Object: dựng example từ các properties con
    if schema_type == "object" or "properties" in schema:
        props = schema.get("properties", {})
        return {
            name: get_example_for_schema(prop_schema, components)
            for name, prop_schema in props.items()
        }

    # Array: dựng example từ item schema
    if schema_type == "array":
        item_schema = schema.get("items", {})
        item_example = get_example_for_schema(item_schema, components)
        return [item_example] if item_example is not None else []

    # Giá trị mặc định theo kiểu dữ liệu khi không có example/enum/default
    defaults = {
        "string": "string",
        "number": 0,
        "integer": 0,
        "boolean": True,
    }
    return defaults.get(schema_type)


def extract_parameters(parameters: list, components: dict = None):
    """Trích xuất danh sách tham số nằm trong 'parameters' (path/query/header/cookie)."""
    result = []
    for p in parameters or []:
        schema = p.get("schema", {})
        result.append({
            "name": p.get("name"),
            "in": p.get("in"),                 # path, query, header, cookie
            "required": p.get("required", False),
            "type": schema.get("type"),
            "description": p.get("description", ""),
            "example": get_example_for_schema(schema, components),
        })
    return result


def extract_request_body_parameters(request_body: dict, components: dict = None):
    """
    Trích xuất danh sách tham số từ requestBody (thường theo dạng
    content -> application/json -> schema -> properties).
    """
    result = []
    if not request_body:
        return result

    required_body = request_body.get("required", False)
    content = request_body.get("content", {})

    for media_type, media_obj in content.items():
        schema = media_obj.get("schema", {})

        # Resolve $ref nếu có
        if "$ref" in schema and components:
            ref_path = schema["$ref"].lstrip("#/").split("/")
            node = components
            try:
                for key in ref_path[1:]:
                    node = node[key]
                schema = node
            except (KeyError, TypeError):
                schema = {}

        props = schema.get("properties", {})
        required_fields = set(schema.get("required", []))

        for name, prop_schema in props.items():
            result.append({
                "name": name,
                "in": "body",
                "media_type": media_type,
                "required": required_body or (name in required_fields),
                "type": prop_schema.get("type"),
                "example": get_example_for_schema(prop_schema, components),
            })

    return result


def extract_response_examples(responses: dict, components: dict = None):
    """Lấy ví dụ response cho từng mã trạng thái (status code), nếu có."""
    result = {}
    for status_code, resp in (responses or {}).items():
        content = resp.get("content", {})
        for media_type, media_obj in content.items():
            if "example" in media_obj:
                example = media_obj["example"]
            else:
                example = get_example_for_schema(media_obj.get("schema", {}), components)
            result[status_code] = {
                "description": resp.get("description", ""),
                "media_type": media_type,
                "example": example,
            }
            break  # chỉ lấy media type đầu tiên cho gọn
    return result


def flatten_response_fields(schema: dict, components: dict = None):
    """
    Duyệt đệ quy một response schema (object/array lồng nhau) và trả về
    một dict phẳng {tên_field: giá_trị_mẫu} cho tất cả field kiểu nguyên thủy
    (string/number/boolean) tìm thấy bên trong, bất kể độ sâu lồng nhau.
    Dùng để lấy "tham số" tham khảo cho các API GET không có input
    (path/query/body) nhưng có dữ liệu trả về hữu ích, ví dụ:
    GET /users/v1/_debug -> {"admin": false, "email": "...", ...}
    """
    result = {}
    if not schema:
        return result

    if "$ref" in schema and components:
        ref_path = schema["$ref"].lstrip("#/").split("/")
        node = components
        try:
            for key in ref_path[1:]:
                node = node[key]
            schema = node
        except (KeyError, TypeError):
            return result

    schema_type = schema.get("type")

    if schema_type == "array" or "items" in schema:
        result.update(flatten_response_fields(schema.get("items", {}), components))
        return result

    if schema_type == "object" or "properties" in schema:
        for name, prop_schema in schema.get("properties", {}).items():
            prop_type = prop_schema.get("type")
            if prop_type in ("object", "array") or "properties" in prop_schema or "items" in prop_schema:
                result.update(flatten_response_fields(prop_schema, components))
            else:
                result[name] = get_example_for_schema(prop_schema, components)
        return result

    return result


def get_success_response_fields(responses: dict, components: dict = None):
    """Lấy field mẫu từ response thành công (2xx) đầu tiên tìm thấy, nếu có."""
    for status_code in sorted(responses or {}):
        if not status_code.startswith("2"):
            continue
        resp = responses[status_code]
        content = resp.get("content", {})
        for media_obj in content.values():
            schema = media_obj.get("schema")
            if schema:
                return flatten_response_fields(schema, components)
    return {}



def extract_apis(spec: dict):
    """Duyệt toàn bộ paths/methods trong spec và trả về danh sách API đã trích xuất."""
    components = spec.get("components", {})
    paths = spec.get("paths", {})

    HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head", "trace"}

    apis = []
    for path, path_item in paths.items():
        # Tham số dùng chung cho mọi method trong path (nếu có khai báo ở path_item)
        common_parameters = path_item.get("parameters", [])

        for method, detail in path_item.items():
            if method.lower() not in HTTP_METHODS:
                continue

            parameters = extract_parameters(
                common_parameters + detail.get("parameters", []), components
            )
            body_parameters = extract_request_body_parameters(
                detail.get("requestBody"), components
            )

            all_parameters = parameters + body_parameters

            # Map tên tham số -> giá trị mẫu (example), dạng key: value đơn giản
            parameters_map = {
                p["name"]: p["example"] for p in all_parameters if p.get("name")
            }

            # Nếu API không có tham số đầu vào (thường gặp ở GET không path/query),
            # dùng field trong response thành công (2xx) làm tham số tham khảo.
            if not parameters_map:
                parameters_map = get_success_response_fields(
                    detail.get("responses", {}), components
                )

            api_entry = {
                "path": path,
                "method": method.upper(),
                "parameters": parameters_map,
            }
            apis.append(api_entry)

    return apis

def main():
    input_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("D:\Duan\datasetAt\openAPI\openapi_crapi.json")
    output_path = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("output/crapi_output.json")

    with open(input_path, "r", encoding="utf-8") as f:
        spec = json.load(f)

    apis = extract_apis(spec)

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(apis, f, ensure_ascii=False, indent=2)

    print(f"Đã trích xuất {len(apis)} API -> {output_path}")
>>>>>>> 6fa91b992d40bc0bf42e9951e3241a7efb6c5411


if __name__ == "__main__":
    main()
>>>>>>> 308fe2053f604568e26e33dd4c25257da99999d8
>>>>>>> 86b001cee26bf15f3b2cb92c5bc7895d4e57e5b0
