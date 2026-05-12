import httpx

class ProviderRouter:
    """Route AI calls to working free providers with automatic fallback."""
    
    PROVIDERS = [
    ("groq",       "https://api.groq.com/openai/v1",                         "llama-3.3-70b-versatile"),
    ("openrouter", "https://openrouter.ai/api/v1",                           "mistralai/mistral-7b-instruct:free"),
    ("nvidia",     "https://integrate.api.nvidia.com/v1",                    "meta/llama-3.3-70b-instruct"),
    ("gemini",     "https://generativelanguage.googleapis.com/v1beta/openai", "gemini-2.0-flash"),
    ]
    
    def __init__(self, config: dict):
        self.config = config
        self.active_provider = None
    
    def call(self, messages: list, max_tokens: int = 1000) -> str:
        """Try each provider in order until one works."""
        providers_config = self.config.get("providers", {})
        ollama_config = self.config.get("ollama", {})
        
        # Try cloud providers first
        for name, base_url, model in self.PROVIDERS:
            api_key = providers_config.get(f"{name}_api_key", "")
            if not api_key:
                continue
            try:
                result = self._call_openai_format(base_url, api_key, model, messages, max_tokens)
                self.active_provider = name
                return result
            except Exception as e:
                print(f"[PHANTOM] {name} failed: {e}, trying next...")
        
        # Try Ollama last (no key needed)
        try:
            host = ollama_config.get("ollama_host", "http://localhost:11434")
            model = ollama_config.get("ollama_model", "qwen2.5:7b")
            result = self._call_ollama(host, model, messages, max_tokens)
            self.active_provider = "ollama"
            return result
        except Exception as e:
            print(f"[PHANTOM] ollama failed: {e}, trying next...")
        
        return "ERROR: All providers failed. Check your API keys."
    
    def _call_openai_format(self, base_url: str, api_key: str, model: str, 
                           messages: list, max_tokens: int) -> str:
        """Call OpenAI-format API endpoint."""
        url = f"{base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json"
        }
        body = {
            "model": model,
            "messages": messages,
            "max_tokens": max_tokens
        }
        with httpx.Client(timeout=30) as client:
            resp = client.post(url, headers=headers, json=body)
            resp.raise_for_status()
            return resp.json()["choices"][0]["message"]["content"]
    
    def _call_ollama(self, host: str, model: str, messages: list, max_tokens: int) -> str:
        """Call Ollama local API."""
        # FIX 1b: Ensure host has http:// prefix
        if not host.startswith("http"):
            host = "http://" + host
        url = f"{host}/api/chat"
        body = {
            "model": model,
            "messages": messages,
            "stream": False
        }
        with httpx.Client(timeout=30) as client:
            resp = client.post(url, json=body)
            resp.raise_for_status()
            return resp.json()["message"]["content"]