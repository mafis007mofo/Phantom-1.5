import os
import re

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE_DIR, "phantom.toml")

def load_config() -> dict:
    """Load and parse phantom.toml manually (no tomllib dependency)."""
    if not os.path.exists(CONFIG_PATH):
        return {}
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            content = f.read()
        return _parse_toml(content)
    except Exception:
        return {}

def _parse_toml(content: str) -> dict:
    """Minimal TOML parser for phantom.toml structure."""
    result = {}
    current_section = None
    for line in content.split("\n"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # Section header [section] or [section.subsection]
        if line.startswith("[") and line.endswith("]"):
            section_name = line[1:-1].strip()
            if "." in section_name:
                parent, child = section_name.split(".", 1)
                if parent not in result:
                    result[parent] = {}
                result[parent][child] = {}
                current_section = (parent, child)
            else:
                result[section_name] = {}
                current_section = (section_name, None)
            continue
        # Key = value
        if "=" in line:
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if current_section:
                parent, child = current_section
                if child:
                    if parent not in result:
                        result[parent] = {}
                    result[parent][child][key] = value
                else:
                    result[parent][key] = value
            else:
                result[key] = value
    return result

def save_config(config: dict) -> None:
    """Write config dict back to CONFIG_PATH as valid TOML."""
    lines = []
    for section, values in config.items():
        if isinstance(values, dict):
            # Check if nested (e.g., providers, kali)
            if any(isinstance(v, dict) for v in values.values()):
                for subsection, subvalues in values.items():
                    lines.append(f"[{section}.{subsection}]")
                    for k, v in subvalues.items():
                        if isinstance(v, str):
                            lines.append(f'{k} = "{v}"')
                        else:
                            lines.append(f"{k} = {v}")
                    lines.append("")
            else:
                lines.append(f"[{section}]")
                for k, v in values.items():
                    if isinstance(v, str):
                        lines.append(f'{k} = "{v}"')
                    else:
                        lines.append(f"{k} = {v}")
                lines.append("")
        else:
            if isinstance(values, str):
                lines.append(f'{section} = "{values}"')
            else:
                lines.append(f"{section} = {values}")
            lines.append("")
    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        f.write("\n".join(lines).strip() + "\n")
    # Confirm write succeeded
    assert os.path.exists(CONFIG_PATH), "Config write failed"

def run_setup(existing: dict) -> dict:
    """Interactive setup wizard. Only overwrite keys if user types something new."""
    print("\n[PHANTOM SETUP] Press Enter to keep existing value in [brackets]\n")
    config = existing.copy()
    
    # PROVIDERS
    print("=== API PROVIDERS ===")
    for key in ["openrouter_api_key", "nvidia_api_key", "gemini_api_key", "groq_api_key"]:
        existing_val = config.get("providers", {}).get(key, "")
        prompt = f"providers.{key}" + (f" [{existing_val[:8]}...]" if existing_val else "") + ": "
        val = input(prompt).strip()
        if val:
            if "providers" not in config:
                config["providers"] = {}
            config["providers"][key] = val
    
    # OLLAMA
    print("\n=== OLLAMA (local fallback) ===")
    ollama = config.get("ollama", {})
    host = input(f"ollama_host [{ollama.get('ollama_host', 'http://localhost:11434')}]: ").strip()
    if host:
        if "ollama" not in config:
            config["ollama"] = {}
        config["ollama"]["ollama_host"] = host
    model = input(f"ollama_model [{ollama.get('ollama_model', 'qwen2.5:7b')}]: ").strip()
    if model:
        if "ollama" not in config:
            config["ollama"] = {}
        config["ollama"]["ollama_model"] = model
    
    # KALI SSH
    print("\n=== KALI SSH ===")
    kali = config.get("kali", {})
    host = input(f"kali_host (IP address) [{kali.get('kali_host', '')}]: ").strip()
    if host:
        if "kali" not in config:
            config["kali"] = {}
        config["kali"]["kali_host"] = host
    port = input(f"kali_port [{kali.get('kali_port', '22')}]: ").strip()
    if port:
        if "kali" not in config:
            config["kali"] = {}
        config["kali"]["kali_port"] = port
    user = input(f"kali_user [{kali.get('kali_user', 'kali')}]: ").strip()
    if user:
        if "kali" not in config:
            config["kali"] = {}
        config["kali"]["kali_user"] = user
    key_path = input(f"kali_ssh_key (full path) [{kali.get('kali_ssh_key', '')}]: ").strip()
    if key_path:
        if "kali" not in config:
            config["kali"] = {}
        config["kali"]["kali_ssh_key"] = key_path
    
    # IDA PRO
    print("\n=== IDA PRO MCP ===")
    ida = config.get("ida", {})
    ida_host = input(f"ida_mcp_host [{ida.get('ida_mcp_host', 'localhost')}]: ").strip()
    if ida_host:
        if "ida" not in config:
            config["ida"] = {}
        config["ida"]["ida_mcp_host"] = ida_host
    ida_port = input(f"ida_mcp_port [{ida.get('ida_mcp_port', '13337')}]: ").strip()
    if ida_port:
        if "ida" not in config:
            config["ida"] = {}
        config["ida"]["ida_mcp_port"] = ida_port
    
    # Save and confirm
    save_config(config)
    print(f"Config saved to {CONFIG_PATH}")
    return config