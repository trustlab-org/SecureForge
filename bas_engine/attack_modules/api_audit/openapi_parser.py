"""
OpenAPI / Swagger Ingestion and Endpoint Extractor.
Parses OpenAPI 2.0 / 3.0 / 3.1 specifications.
"""
import logging
from typing import Dict, List, Any, Optional

logger = logging.getLogger("secureforge.openapi_parser")


class OpenAPIParser:
    @staticmethod
    def parse_spec(spec_data: Dict[str, Any], base_url: str = "") -> List[Dict[str, Any]]:
        """Parses an OpenAPI / Swagger dictionary and extracts all endpoints and parameters."""
        endpoints = []
        paths = spec_data.get("paths", {})
        
        # Determine servers / host
        servers = spec_data.get("servers", [])
        if servers and isinstance(servers, list):
            server_url = servers[0].get("url", "")
            if server_url.startswith("http"):
                base_url = server_url
        elif spec_data.get("host"):
            schemes = spec_data.get("schemes", ["https"])
            base_url = f"{schemes[0]}://{spec_data.get('host')}{spec_data.get('basePath', '')}"

        for path, methods in paths.items():
            if not isinstance(methods, dict):
                continue
            for method, details in methods.items():
                if method.lower() not in ["get", "post", "put", "delete", "patch", "options", "head"]:
                    continue

                operation_id = details.get("operationId", f"{method.upper()} {path}")
                summary = details.get("summary", "")
                parameters = details.get("parameters", [])
                security = details.get("security", spec_data.get("security", []))

                endpoints.append({
                    "path": path,
                    "method": method.upper(),
                    "operation_id": operation_id,
                    "summary": summary,
                    "has_auth": bool(security),
                    "parameters": [
                        {
                            "name": p.get("name"),
                            "in": p.get("in"),
                            "required": p.get("required", False)
                        }
                        for p in parameters if isinstance(p, dict)
                    ],
                    "full_url": f"{base_url.rstrip('/')}/{path.lstrip('/')}" if base_url else path
                })

        return endpoints
