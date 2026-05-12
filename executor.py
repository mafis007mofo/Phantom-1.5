import os
import re
import paramiko

class KaliExecutor:
    """Run commands on Kali Linux via SSH key authentication."""
    
    BLOCKED = ["rm -rf /", "mkfs", ":(){:|:&}", "dd if=/dev/zero", "shutdown", "reboot"]
    
    def __init__(self, config: dict):
        self.config = config
        self.client = None
        self.connected = False
    
    def connect(self) -> tuple:
        """Establish SSH connection with key auth."""
        host = self.config.get("kali_host", "")
        if not host or host == "not set":
            return False, "Kali not configured. Run --setup"
        try:
            port = int(self.config.get("kali_port", 22))
            user = self.config.get("kali_user", "kali")
            raw_key = self.config.get("kali_ssh_key", "")
            key_path = os.path.expanduser(raw_key.replace("\\", os.sep))
            
            self.client = paramiko.SSHClient()
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            
            if key_path and not os.path.exists(key_path):
                return False, f"SSH key not found: {key_path}"
            key_path_arg = key_path if key_path else None
            
            self.client.connect(
                hostname=host,
                port=port,
                username=user,
                key_filename=key_path_arg,
                timeout=10,
                allow_agent=True,
                look_for_keys=True
            )
            self.connected = True
            return True, f"Connected to {host}"
        except Exception as e:
            self.client = None
            self.connected = False
            return False, f"SSH connect failed: {e}"
    
    def run(self, command: str, timeout: int = 120) -> dict:
        """Execute command on Kali, return structured result."""
        if not self.connected:
            ok, msg = self.connect()
            if not ok:
                return {"ok": False, "output": msg, "exit_code": -1}
        
        # Block dangerous commands
        for blocked in self.BLOCKED:
            if blocked in command:
                return {"ok": False, "output": "Command blocked", "exit_code": -1}
        
        try:
            stdin, stdout, stderr = self.client.exec_command(command, timeout=timeout)
            output = stdout.read().decode("utf-8", errors="replace")
            error = stderr.read().decode("utf-8", errors="replace")
            exit_code = stdout.channel.recv_exit_status()
            
            combined = self._clean_output(output + error)
            return {
                "ok": exit_code == 0,
                "output": combined,
                "exit_code": exit_code
            }
        except Exception as e:
            self.client = None
            self.connected = False
            return {"ok": False, "output": str(e), "exit_code": -1}
    
    def _clean_output(self, raw: str) -> str:
        """Remove ANSI codes and terminal control sequences."""
        # Remove ANSI escape codes
        ansi = re.compile(r'\x1b\[[0-9;]*[mGKHFJABCDsuhl]')
        out = ansi.sub('', raw)
        # Remove terminal control sequences
        out = re.sub(r'\x1b\][^\x07]*\x07', '', out)
        out = re.sub(r'\[\?[0-9]+[hl]', '', out)
        out = re.sub(r'\[[0-9;]*[mGKHF]', '', out)
        # Remove proxychains spam lines
        lines = out.split('\n')
        clean = []
        for line in lines:
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith('[proxychains]'):
                continue
            if stripped.startswith('[sudo]'):
                continue
            if 'DLL init' in stripped:
                continue
            if stripped in (']0', ']0;', ')0'):
                continue
            clean.append(line.rstrip())
        return '\n'.join(clean).strip()
    
    def list_tools(self) -> list:
        """Check which pentesting tools are available on Kali."""
        tools = ["nmap", "masscan", "nikto", "sqlmap", "hydra", "gobuster", "ffuf", "msfconsole", "wfuzz"]
        available = []
        result = self.run(f"which {' '.join(tools)}")
        if result["ok"]:
            for line in result["output"].strip().split("\n"):
                if line and not line.endswith("not found"):
                    tool = line.split("/")[-1]
                    display_name = "metasploit" if tool == "msfconsole" else tool
                    if tool in tools:
                        available.append(display_name)
        return available
    
    def is_connected(self) -> bool:
        """Return connection status."""
        return self.connected