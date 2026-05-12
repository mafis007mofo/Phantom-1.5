import os
import re
from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from rich.syntax import Syntax
from rich.markdown import Markdown

try:
    from prompt_toolkit import PromptSession
    from prompt_toolkit.history import FileHistory
    PROMPT_TOOLKIT_AVAILABLE = True
except ImportError:
    PROMPT_TOOLKIT_AVAILABLE = False

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
HISTORY_FILE = os.path.join(BASE_DIR, ".phantom_history")

BANNER_ART = """██████╗ ██╗  ██╗ █████╗ ███╗  ██╗████████╗ ██████╗ ███╗  ███╗
██╔══██╗██║  ██║██╔══██╗████╗ ██║╚══██╔══╝██╔═══██╗████╗████║
██████╔╝███████║███████║██╔██╗██║   ██║   ██║   ██║██╔████╔██║
██╔═══╝ ██╔══██║██╔══██║██║╚████║   ██║   ██║   ██║██║╚██╔╝██║
██║     ██║  ██║██║  ██║██║ ╚███║   ██║   ╚██████╔╝██║ ╚═╝ ██║
╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚══╝   ╚═╝    ╚═════╝ ╚═╝     ╚═╝"""

class UI:
    """Terminal display using Rich library."""
    
    def __init__(self):
        self.console = Console()
        if PROMPT_TOOLKIT_AVAILABLE:
            self.session = PromptSession(history=FileHistory(HISTORY_FILE))
    
    def banner(self, kali_status: str, ida_status: str, vault_count: int, provider_name: str):
        """Render full banner with status lines."""
        # FIX 2: Soft warning instead of assertion - NEVER crash
        first_line = BANNER_ART.split("\n")[0]
        first_line_len = len(first_line)
        if first_line_len > 80:
            self.console.print("[yellow]Warning: banner may be too wide for some terminals[/yellow]")
        
        banner_text = Text(BANNER_ART, style="bold cyan")
        panel = Panel(
            banner_text,
            border_style="cyan",
            padding=(1, 4),
            subtitle="Autonomous Cybersecurity Agent v1.5",
            subtitle_align="right"
        )
        self.console.print(panel)
        
        # Status lines
        self.console.print(f"[cyan]Kali[/cyan]    : {kali_status}")
        self.console.print(f"[cyan]IDA Pro[/cyan] : {ida_status}")
        self.console.print(f"[cyan]Vault[/cyan]   : {vault_count} memories")
        self.console.print(f"[cyan]Model[/cyan]   : {provider_name}")
        self.console.print()
    
    def print_response(self, text: str):
        """Render AI response with appropriate formatting."""
        # Check for code blocks
        if "```" in text:
            parts = text.split("```")
            for i, part in enumerate(parts):
                if i % 2 == 1:  # Code block
                    lines = part.strip().split("\n")
                    lang = lines[0].strip() if lines else ""
                    code = "\n".join(lines[1:]) if len(lines) > 1 else part.strip()
                    self.console.print(Syntax(code, lang or "text", theme="monokai", line_numbers=False))
                elif part.strip():
                    self.console.print(Markdown(part.strip()))
        # FIX 6: Check for assembly with real address pattern
        elif any(re.match(r'^[0-9a-fA-F]{4,16}[:\s]', line.strip())
                 for line in text.split("\n") if line.strip()):
            for line in text.split("\n"):
                if re.match(r'^[0-9a-fA-F]{4,16}[:\s]', line.strip()):
                    self.console.print(f"[cyan]{line}[/cyan]")
                else:
                    self.console.print(line)
        else:
            self.console.print(Markdown(text))
        self.console.print()
    
    def print_tool_call(self, tool: str, result: str):
        """Show tool execution with truncated output."""
        self.console.print(f"[yellow]→ {tool}[/yellow]")
        lines = result.split("\n")
        if len(lines) > 50:
            result = "\n".join(lines[:50]) + f"\n... ({len(lines) - 50} more lines)"
        self.console.print(Panel(result, style="dim", border_style="gray"))
    
    def print_error(self, message: str):
        """Display error message."""
        self.console.print(f"[red]✗ {message}[/red]")
    
    def print_info(self, message: str):
        """Display info message."""
        self.console.print(f"[cyan]ℹ {message}[/cyan]")
    
    def get_input(self) -> str:
        """Get user input with history support."""
        if PROMPT_TOOLKIT_AVAILABLE:
            return self.session.prompt("PHANTOM > ")
        return input("PHANTOM > ")