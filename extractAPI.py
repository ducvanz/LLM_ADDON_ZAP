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


if __name__ == "__main__":
    main()