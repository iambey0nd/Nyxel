"""
Turns an OpenAPI 3 / Swagger 2 specification into the crawled-page entries
the DAST modules consume, so an API is tested endpoint by endpoint instead
of relying on the crawler to discover it.

Each entry's URL is directly testable:
  - path templates are filled in ({id} -> the parameter's example/default,
    or "1"), so modules hit a real route instead of a literal "{id}";
  - documented query parameters are put in the query string with an example
    value, so every injection module (which tests query parameters it finds
    in the URL) actually exercises them;
  - JSON request bodies keep their example and string/ID field lists for
    the modules that test JSON bodies.
"""
import json
import re
from typing import Optional
from urllib.parse import urlencode, urljoin, urlparse

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
_ID_NAME_RE = re.compile(r"(^id$|id$|Id$|_id$)", re.IGNORECASE)


class OpenAPIError(Exception):
    pass


def parse_spec_text(raw: str) -> dict:
    try:
        spec = json.loads(raw)
    except ValueError:
        import yaml
        try:
            spec = yaml.safe_load(raw)
        except yaml.YAMLError as e:
            raise OpenAPIError(f"Not valid JSON or YAML ({type(e).__name__}).") from e
    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        raise OpenAPIError("This doesn't look like an OpenAPI/Swagger spec (no 'paths' object).")
    return spec


def _resolver(spec: dict):
    """$ref resolution for both OpenAPI 3 (#/components/...) and Swagger 2
    (#/definitions/, #/parameters/), following chains up to a few hops."""
    def resolve(obj, depth=0):
        if not isinstance(obj, dict) or "$ref" not in obj or depth > 5:
            return obj if isinstance(obj, dict) else {}
        ref = obj["$ref"]
        if not ref.startswith("#/"):
            return {}
        node = spec
        for part in ref[2:].split("/"):
            node = node.get(part, {}) if isinstance(node, dict) else {}
        return resolve(node, depth + 1)
    return resolve


def _example_value(param: dict, resolve) -> str:
    schema = resolve(param.get("schema", {})) if param.get("schema") else param
    for key in ("example", "default"):
        if key in param:
            return str(param[key])
        if key in schema:
            return str(schema[key])
    enum = schema.get("enum") or param.get("enum")
    if enum:
        return str(enum[0])
    ptype = schema.get("type") or param.get("type")
    return "1" if ptype in ("integer", "number") else ("true" if ptype == "boolean" else "test")


def _base_path(spec: dict, target: str) -> str:
    """The API's path prefix (Swagger 2 basePath, or the path of an OpenAPI
    3 server URL) unless the target URL already includes it."""
    prefix = ""
    if spec.get("basePath"):
        prefix = spec["basePath"]
    else:
        servers = spec.get("servers") or []
        if servers and isinstance(servers[0], dict):
            prefix = urlparse(str(servers[0].get("url", ""))).path
    prefix = "/" + prefix.strip("/") if prefix.strip("/") else ""
    target_path = urlparse(target).path.rstrip("/")
    if prefix and target_path.endswith(prefix):
        return ""
    return prefix


def _json_body(operation: dict, resolve, swagger2_params: list) -> Optional[dict]:
    """The operation's JSON body: an example plus which fields are strings
    (injection targets) and which are numeric IDs (IDOR targets)."""
    schema, example = None, None
    body = operation.get("requestBody")
    if isinstance(body, dict):
        content = resolve(body).get("content", {}).get("application/json", {})
        schema = resolve(content.get("schema", {}))
        example = content.get("example")
    for p in swagger2_params:  # Swagger 2: a parameter with in: body
        if p.get("in") == "body":
            schema = resolve(p.get("schema", {}))
            example = schema.get("example")
    if not isinstance(schema, dict):
        return None
    properties = {k: resolve(v) for k, v in (schema.get("properties") or {}).items()}
    if not isinstance(example, dict):
        # No example in the spec: build one from the schema.
        example = {}
        for name, prop in properties.items():
            example[name] = (prop.get("example") if "example" in prop else
                             1 if prop.get("type") in ("integer", "number") else
                             True if prop.get("type") == "boolean" else
                             "test" if prop.get("type", "string") == "string" else None)
        example = {k: v for k, v in example.items() if v is not None}
    string_fields = [n for n, p in properties.items() if p.get("type") == "string" and n in example]
    numeric_id_fields = [n for n, p in properties.items()
                         if p.get("type") in ("integer", "number") and n in example
                         and isinstance(example[n], (int, float)) and _ID_NAME_RE.search(n)]
    if not string_fields and not numeric_id_fields:
        return None
    return {"example": example, "string_fields": string_fields, "numeric_id_fields": numeric_id_fields}


def spec_to_pages(spec: dict, target: str) -> list:
    """Crawled-page entries for every path in the spec."""
    resolve = _resolver(spec)
    prefix = _base_path(spec, target)
    pages = []
    for path, path_item in (spec.get("paths") or {}).items():
        if not isinstance(path_item, dict):
            continue
        shared = [resolve(p) for p in path_item.get("parameters", []) if isinstance(p, dict)]
        query, inputs, path_values = {}, [], {}
        json_target, json_method, write_methods = None, None, []
        for method, op in path_item.items():
            if method.lower() not in HTTP_METHODS or not isinstance(op, dict):
                continue
            params = shared + [resolve(p) for p in op.get("parameters", []) if isinstance(p, dict)]
            for p in params:
                name, where = p.get("name"), p.get("in", "query")
                if not name:
                    continue
                inputs.append({"name": name, "type": where})
                if where == "path":
                    path_values.setdefault(name, _example_value(p, resolve))
                elif where == "query" and method.lower() == "get":
                    query.setdefault(name, _example_value(p, resolve))
            if method.lower() in ("post", "put", "patch"):
                write_methods.append(method.upper())
                if json_target is None:
                    json_target = _json_body(op, resolve, params)
                    json_method = method.upper() if json_target else None

        concrete = re.sub(r"\{([^}]+)\}", lambda m: path_values.get(m.group(1), "1"), path)
        # Resolved like a relative link from the target, as before: a target
        # of https://host/ (or https://host/login) puts /users at https://host/users.
        url = urljoin(target, (prefix + "/" + concrete.lstrip("/")).lstrip("/"))
        if query:
            url += "?" + urlencode(query)
        entry = {
            "url": url,
            "forms": [{"method": "POST", "inputs": inputs}] if write_methods else [],
            "loot": {"links": {"external": [], "internal": []}},
            "openapi_imported": True,
        }
        if json_target:
            entry["json_body_method"] = json_method
            entry["json_body_example"] = json_target["example"]
            entry["json_body_string_fields"] = json_target["string_fields"]
            entry["json_body_numeric_id_fields"] = json_target["numeric_id_fields"]
        pages.append(entry)
    return pages
