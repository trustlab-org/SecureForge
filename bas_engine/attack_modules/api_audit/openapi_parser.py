"""
OpenAPI / Swagger Ingestion and Endpoint Extractor.
Parses OpenAPI 2.0 / 3.0 / 3.1 specifications.
"""
import logging
from typing import Any, Dict, List

logger = logging.getLogger("secureforge.openapi_parser")


class OpenAPIParser:
    @staticmethod
    def parse_spec(spec_data: Dict[str, Any], base_url: str = "") -> List[Dict[str, Any]]:
        """Parse an OpenAPI / Swagger dictionary and extract endpoints and parameters."""
        endpoints: List[Dict[str, Any]] = []
        paths = spec_data.get("paths", {}) or {}

        servers = spec_data.get("servers", [])
        if servers and isinstance(servers, list) and isinstance(servers[0], dict):
            server_url = servers[0].get("url", "")
            if isinstance(server_url, str) and server_url.startswith("http"):
                base_url = server_url
        elif spec_data.get("host"):
            schemes = spec_data.get("schemes", ["https"])
            base_url = f"{schemes[0]}://{spec_data.get('host')}{spec_data.get('basePath', '')}"

        for path, methods in paths.items():
            if not isinstance(methods, dict):
                continue
            path_params = methods.get("parameters", []) if isinstance(methods.get("parameters"), list) else []
            for method, details in methods.items():
                if method.lower() not in ("get", "post", "put", "delete", "patch", "options", "head"):
                    continue
                if not isinstance(details, dict):
                    continue

                operation_id = details.get("operationId", f"{method.upper()} {path}")
                summary = details.get("summary", "")
                op_params = details.get("parameters", [])
                parameters = list(path_params) + (op_params if isinstance(op_params, list) else [])
                security = details.get("security", spec_data.get("security", []))

                endpoints.append(
                    {
                        "path": path,
                        "method": method.upper(),
                        "operation_id": operation_id,
                        "summary": summary,
                        "has_auth": bool(security),
                        "parameters": [
                            {
                                "name": p.get("name"),
                                "in": p.get("in"),
                                "required": p.get("required", False),
                            }
                            for p in parameters
                            if isinstance(p, dict)
                        ],
                        "full_url": f"{base_url.rstrip('/')}/{path.lstrip('/')}" if base_url else path,
                    }
                )

        return endpoints
