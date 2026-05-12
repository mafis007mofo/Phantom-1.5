import httpx

class IDABridge:
    """Connect to IDA Pro MCP server using JSON-RPC 2.0 protocol."""
    
    def __init__(self, host: str = "localhost", port: int = 13337):
        self.host = host
        self.port = port
        self.base_url = f"http://{host}:{port}"
        self.available = False
        self._req_id = 1
    
    def _rpc(self, method: str, params: dict, timeout: int = 30) -> dict:
        """Call JSON-RPC 2.0 method on IDA MCP server."""
        try:
            body = {
                "jsonrpc": "2.0",
                "method": method,
                "params": params,
                "id": self._req_id
            }
            self._req_id += 1
            
            with httpx.Client(timeout=timeout) as client:
                resp = client.post(f"{self.base_url}/mcp", json=body)
                resp.raise_for_status()
                return resp.json()
        except Exception as e:
            return {"error": str(e)}
    
    def check(self) -> bool:
        """Health check for IDA MCP server."""
        result = self._rpc("get_metadata", {}, timeout=3)
        if "error" not in result:
            self.available = True
        else:
            self.available = False
        return self.available
    
    def get_metadata(self) -> dict:
        """Get binary metadata: filename, md5, arch, bits, size."""
        result = self._rpc("get_metadata", {})
        if "error" in result:
            print(f"[PHANTOM IDA ERROR] get_metadata failed: {result['error']}")
            return {}
        return result.get("result", {})
    
    def list_functions(self, offset: int = 0, count: int = 50) -> list:
        """List functions in binary with name, address, size."""
        result = self._rpc("list_functions", {"offset": offset, "count": count})
        if "error" in result:
            print(f"[PHANTOM IDA ERROR] list_functions failed: {result['error']}")
            return []
        return result.get("result", [])
    
    def decompile(self, address: str) -> str:
        """Decompile function at address to C code."""
        result = self._rpc("decompile_function", {"address": address})
        if "error" in result:
            return f"Decompilation failed: {result['error']}"
        return result.get("result", "Decompilation failed: no result")
    
    def get_assembly(self, address: str, count: int = 20) -> str:
        """Get disassembly at address (count instructions)."""
        result = self._rpc("get_disassembly", {"address": address, "count": count})
        if "error" in result:
            return f"Disassembly failed: {result['error']}"
        return result.get("result", "Disassembly failed: no result")
    
    def get_xrefs(self, address: str) -> list:
        """Get cross-references to address (who calls this function)."""
        result = self._rpc("get_xrefs_to", {"address": address})
        if "error" in result:
            print(f"[PHANTOM IDA ERROR] get_xrefs failed: {result['error']}")
            return []
        return result.get("result", [])
    
    def rename_function(self, address: str, new_name: str) -> bool:
        """Rename function at address."""
        result = self._rpc("set_name", {"address": address, "name": new_name})
        if "error" in result:
            print(f"[PHANTOM IDA ERROR] rename_function failed: {result['error']}")
            return False
        return True
    
    def add_comment(self, address: str, comment: str) -> bool:
        """Add comment at address in IDA database."""
        result = self._rpc("set_comment", {"address": address, "comment": comment})
        if "error" in result:
            print(f"[PHANTOM IDA ERROR] add_comment failed: {result['error']}")
            return False
        return True
    
    def find_strings(self, min_length: int = 4) -> list:
        """Find all strings in binary with value and address."""
        result = self._rpc("list_strings", {"min_length": min_length})
        if "error" in result:
            print(f"[PHANTOM IDA ERROR] find_strings failed: {result['error']}")
            return []
        return result.get("result", [])
    
    def list_imports(self) -> list:
        """List all imported functions with name, address, module."""
        result = self._rpc("list_imports", {})
        if "error" in result:
            print(f"[PHANTOM IDA ERROR] list_imports failed: {result['error']}")
            return []
        return result.get("result", [])
    
    def get_function_at(self, address: str) -> dict:
        """Get function info at address: name, address, size, comment."""
        result = self._rpc("get_function_at", {"address": address})
        if "error" in result:
            print(f"[PHANTOM IDA ERROR] get_function_at failed: {result['error']}")
            return {}
        return result.get("result", {})
    
    def execute_python(self, code: str) -> str:
        """Run Python script inside IDA. Requires --unsafe flag on MCP server."""
        result = self._rpc("execute_python", {"code": code})
        if "error" in result:
            return f"Python execution failed: {result['error']}"
        return result.get("result", "Python execution failed: no result")
    
    def analyze_binary(self) -> dict:
        """Full autonomous binary analysis - metadata, functions, imports, strings."""
        analysis = {
            "metadata": {},
            "functions": [],
            "imports": [],
            "strings": [],
            "summary": ""
        }
        
        # Get metadata
        metadata = self.get_metadata()
        if metadata:
            analysis["metadata"] = metadata
        
        # Get first 20 functions
        functions = self.list_functions(count=20)
        if functions:
            analysis["functions"] = functions
        
        # Get all imports
        imports = self.list_imports()
        if imports:
            analysis["imports"] = imports
        
        # Get strings (first 30)
        strings = self.find_strings()
        if strings:
            analysis["strings"] = strings[:30]
        
        # Build summary
        filename = metadata.get("filename", "unknown")
        arch = metadata.get("arch", "unknown")
        bits = metadata.get("bits", "?")
        func_count = len(functions)
        import_count = len(imports)
        string_count = len(strings)
        
        analysis["summary"] = (
            f"Binary: {filename}, {arch} {bits}-bit, "
            f"{func_count} functions (showing first 20), "
            f"{import_count} imports, "
            f"{string_count} strings (showing first 30)"
        )
        
        return analysis
    
    # Legacy methods for backward compatibility
    def rename(self, address: str, new_name: str) -> bool:
        """Legacy alias for rename_function."""
        return self.rename_function(address, new_name)