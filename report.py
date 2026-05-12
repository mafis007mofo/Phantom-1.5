import os
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

class AnalysisReport:
    """Generates human-readable markdown reports of IDA Pro analysis work."""
    
    def __init__(self, binary_name: str = "unknown"):
        self.binary_name = binary_name
        self.created_at = datetime.now().isoformat()
        self.sections = []
        self.findings = []
        self.commands_run = []
        self.renamed_functions = []
        self.comments_added = []
        self.strings_found = []
        self.imports_found = []
        self.metadata = {}
    
    def add_section(self, title: str, content: str) -> None:
        """Add a named section to the report."""
        self.sections.append({
            "title": title,
            "content": content,
            "time": datetime.now().strftime("%H:%M:%S")
        })
    
    def add_finding(self, finding: str, severity: str = "INFO") -> None:
        """Add a notable finding. Severity: INFO / LOW / MEDIUM / HIGH / CRITICAL"""
        self.findings.append({
            "finding": finding,
            "severity": severity,
            "time": datetime.now().strftime("%H:%M:%S")
        })
    
    def add_command(self, tool: str, result: str) -> None:
        """Record a tool call and its result."""
        self.commands_run.append({
            "tool": tool,
            "result": result[:300] + ("..." if len(result) > 300 else ""),
            "time": datetime.now().strftime("%H:%M:%S")
        })
    
    def add_rename(self, address: str, old_name: str, new_name: str, reason: str) -> None:
        """Record a function rename with explanation."""
        self.renamed_functions.append({
            "address": address,
            "old": old_name,
            "new": new_name,
            "reason": reason
        })
    
    def add_comment(self, address: str, comment: str) -> None:
        """Record a comment added in IDA."""
        self.comments_added.append({
            "address": address,
            "comment": comment
        })
    
    def set_metadata(self, metadata: dict) -> None:
        """Set binary metadata from IDA analyze_binary()."""
        self.metadata = metadata
    
    def save(self, filename: str = None) -> str:
        """Write report to file. Returns the file path."""
        if not filename:
            safe_name = self.binary_name.replace(" ", "_").replace("/", "_")
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = os.path.join(BASE_DIR, f"phantom_ida_analysis_{safe_name}_{timestamp}.md")
        
        lines = []
        
        # Header
        lines.append("# PHANTOM IDA Pro Analysis Report")
        lines.append(f"**Binary:** {self.binary_name}")
        lines.append(f"**Analysis Started:** {self.created_at}")
        lines.append(f"**Report Generated:** {datetime.now().isoformat()}")
        lines.append("")
        
        # Binary metadata
        if self.metadata:
            lines.append("---")
            lines.append("## Binary Overview")
            lines.append("")
            lines.append(f"- **File:** {self.metadata.get('filename', 'unknown')}")
            lines.append(f"- **Architecture:** {self.metadata.get('arch', '?')} {self.metadata.get('bits', '?')}-bit")
            lines.append(f"- **Size:** {self.metadata.get('size', '?')} bytes")
            lines.append(f"- **MD5:** {self.metadata.get('md5', '?')}")
            lines.append("")
        
        # Key findings
        if self.findings:
            lines.append("---")
            lines.append("## Key Findings")
            lines.append("")
            severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
            for sev in severity_order:
                sev_findings = [f for f in self.findings if f["severity"] == sev]
                if sev_findings:
                    emoji = {
                        "CRITICAL": "🔴",
                        "HIGH": "🟠",
                        "MEDIUM": "🟡",
                        "LOW": "🔵",
                        "INFO": "⚪"
                    }.get(sev, "•")
                    lines.append(f"### {emoji} {sev}")
                    for f in sev_findings:
                        lines.append(f"- `{f['time']}` {f['finding']}")
                    lines.append("")
        
        # Analysis sections
        if self.sections:
            lines.append("---")
            lines.append("## Analysis Walkthrough")
            lines.append("")
            lines.append("*This section explains what PHANTOM did and why, step by step in plain English.*")
            lines.append("")
            for i, section in enumerate(self.sections, 1):
                lines.append(f"### Step {i}: {section['title']}")
                lines.append(f"*{section['time']}*")
                lines.append("")
                lines.append(section["content"])
                lines.append("")
        
        # Renamed functions
        if self.renamed_functions:
            lines.append("---")
            lines.append("## Functions Identified and Renamed")
            lines.append("")
            lines.append("| Address | Original Name | New Name | Why |")
            lines.append("|---------|--------------|----------|-----|")
            for r in self.renamed_functions:
                lines.append(f"| `{r['address']}` | `{r['old']}` | `{r['new']}` | {r['reason']} |")
            lines.append("")
        
        # Comments added
        if self.comments_added:
            lines.append("---")
            lines.append("## Comments Added in IDA")
            lines.append("")
            for c in self.comments_added:
                lines.append(f"- `{c['address']}` — {c['comment']}")
            lines.append("")
        
        # Imports analysis
        if self.imports_found:
            lines.append("---")
            lines.append("## Imported Functions")
            lines.append("")
            lines.append("*These are external functions the binary calls, revealing its capabilities.*")
            lines.append("")
            for imp in self.imports_found[:50]:
                lines.append(f"- `{imp.get('name', '?')}` from `{imp.get('module', '?')}` @ {imp.get('address', '?')}")
            lines.append("")
        
        # Strings found
        if self.strings_found:
            lines.append("---")
            lines.append("## Interesting Strings")
            lines.append("")
            lines.append("*Strings embedded in the binary often reveal passwords, URLs, error messages, and functionality.*")
            lines.append("")
            for s in self.strings_found[:40]:
                val = s.get("value", "?")
                addr = s.get("address", "?")
                lines.append(f"- `{addr}` → `{val}`")
            lines.append("")
        
        # Full command log
        if self.commands_run:
            lines.append("---")
            lines.append("## Full Tool Call Log")
            lines.append("")
            lines.append("*Every action PHANTOM took, in order.*")
            lines.append("")
            for i, cmd in enumerate(self.commands_run, 1):
                lines.append(f"#### {i}. `{cmd['tool']}` at {cmd['time']}")
                lines.append("```")
                lines.append(cmd["result"])
                lines.append("```")
                lines.append("")
        
        # Footer
        lines.append("---")
        lines.append("*Report generated by PHANTOM 1.5 — Autonomous Cybersecurity Agent*")
        
        # Write file
        try:
            with open(filename, "w", encoding="utf-8") as f:
                f.write("\n".join(lines))
            return filename
        except Exception as e:
            print(f"[PHANTOM REPORT ERROR] Failed to save: {e}")
            return ""