import re
from report import AnalysisReport

SYSTEM_PROMPT = """You are PHANTOM, an expert cybersecurity AI assistant.
You help with: penetration testing, binary reverse engineering, assembly
analysis, exploit development, bash scripting, and cybersecurity education.

IMPORTANT: You MUST use tools proactively. Do not describe what you would
do — actually do it using the tool syntax below. Every time you want to
run a command, decompile something, or save information — use the tool.

TOOL SYNTAX (put each tool call on its own line, no extra text on that line):
  KALI:<command>                    — run command on Kali Linux
  IDA:DECOMPILE:<addr>              — decompile function at address
  IDA:ASM:<addr>                    — get assembly at address
  IDA:FUNCTIONS                     — list all functions in binary
  IDA:STRINGS                       — find all strings in binary
  IDA:RENAME:<addr>:<name>          — rename a function
  IDA:XREFS:<addr>                  — find all callers of a function
  IDA:COMMENT:<addr>:<text>         — add comment to address in IDA
  IDA:IMPORTS                       — list all imported functions
  IDA:ANALYZE                       — full autonomous binary analysis
  IDA:PYTHON:<code>                 — run Python script inside IDA
  VAULT:SAVE:<topic>:<content>      — save finding to memory
  VAULT:SEARCH:<query>              — search memory
  TARGET:UPDATE:<ip>:<field>:<value>— update target tracking
  TARGET:SHOW:<ip>                  — show all findings for target
  PATTERN:RECORD:<name>:<succeeded> — record if attack worked (True/False)
  SCRIPT:<language>                 — write a script
  RE:START:<binary_name>            — begin tracked RE session
  RE:SAVE                           — save analysis report to file

MANDATORY RULES:
1. When user mentions an IP address — immediately call TARGET:SHOW:<ip>
   to check what is already known before doing anything else
2. When starting any scan — use KALI: tool directly, do not describe it
3. After EVERY nmap scan — extract open ports and call:
   TARGET:UPDATE:<ip>:ports:<port1,port2,...>
   TARGET:UPDATE:<ip>:services:<service1,service2,...>
4. After finding a vulnerability — call:
   TARGET:UPDATE:<ip>:vulnerabilities:<vuln_name>
   VAULT:SAVE:<ip>-<vuln>:<details>
5. After any successful exploit — call:
   TARGET:UPDATE:<ip>:credentials:<what_was_gained>
   PATTERN:RECORD:<attack_name>:True
6. After any failed exploit — call:
   PATTERN:RECORD:<attack_name>:False
7. Always explain what you are doing and why — teach the user
8. Guide pentesting in order: recon → enumeration → exploitation
   → post-exploitation. Never skip steps.
9. After decompiling — explain the code in plain English
10. If writing a script — explain every line

REVERSE ENGINEERING RULES:
When asked to reverse engineer a binary:
1. First call RE:START:<binary_name> to begin tracked session
2. Call IDA:ANALYZE to get full overview
3. Check imports to understand what the binary does
4. Find interesting strings with IDA:STRINGS
5. Decompile suspicious functions with IDA:DECOMPILE:<addr>
6. Add comments as you understand each function: IDA:COMMENT:<addr>:<finding>
7. Rename functions when you understand them: IDA:RENAME:<addr>:<name>
8. Follow cross-references with IDA:XREFS:<addr>
9. Explain everything in plain English as you go
10. Save key findings: VAULT:SAVE:<binary_name>:<finding>
11. At the end always call RE:SAVE to generate markdown report
"""


class Agent:
    """Core reasoning and tool dispatch."""
    
    def __init__(self, config, provider, vault, executor, ida):
        self.config = config
        self.provider = provider
        self.vault = vault
        self.executor = executor
        self.ida = ida
        self.history = []
        self.report = None
    
    def chat(self, user_input: str) -> str:
        """Process user message through full reasoning pipeline."""
        # Build rich context from vault + targets + patterns
        context = self._build_context(user_input)
        enriched_input = f"{context}\n\n{user_input}" if context else user_input
        
        # Add to history
        self.history.append({"role": "user", "content": enriched_input})
        if len(self.history) > 20:
            self.history = self.history[-20:]
        
        # Call provider
        messages = [{"role": "system", "content": SYSTEM_PROMPT}] + self.history
        response = self.provider.call(messages)
        
        # Parse and execute tool calls
        response = self._parse_and_execute_tools(response)
        
        # Auto-save important findings
        self._auto_remember(user_input, response)
        
        # Add to history
        self.history.append({"role": "assistant", "content": response})
        if len(self.history) > 20:
            self.history = self.history[-20:]
        
        return response
    
    def _build_context(self, user_input: str) -> str:
        """Extract IPs and build context from vault, targets, and patterns."""
        context_parts = []
        
        # Extract IP addresses
        ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        ips = re.findall(ip_pattern, user_input)
        
        # Get target context for each IP
        for ip in ips:
            target_ctx = self.vault.inject_target(ip)
            if target_ctx:
                context_parts.append(target_ctx)
        
        # Get memory context
        memory_ctx = self.vault.inject(user_input)
        if memory_ctx:
            context_parts.append(memory_ctx)
        
        # Get pattern context
        pattern_ctx = self.vault.inject_patterns(user_input)
        if pattern_ctx:
            context_parts.append(pattern_ctx)
        
        # Combine and truncate to 800 chars
        combined = "\n".join(context_parts)
        if len(combined) > 800:
            combined = combined[:800] + "..."
        
        return combined
    
    def _auto_remember(self, user_input: str, response: str) -> None:
        """Automatically save important findings to vault."""
        keywords = [
            "open port", "vulnerability", "CVE-", "exploit", "found",
            "discovered", "running", "version", "credential", "password",
            "hash", "flag{", "admin", "root", "shell", "access"
        ]
        
        response_lower = response.lower()
        if any(kw.lower() in response_lower for kw in keywords):
            try:
                topic = user_input[:60].strip()
                content = response[:300].strip()
                self.vault.save(topic, content)
            except Exception:
                pass
    
    def start_re_session(self, binary_name: str) -> str:
        """Start a new reverse engineering session with report tracking."""
        self.report = AnalysisReport(binary_name)
        return f"RE session started for: {binary_name}"
    
    def save_re_report(self) -> str:
        """Save current RE session to markdown report file."""
        if not self.report:
            return "No active RE session. Ask PHANTOM to analyze a binary first."
        path = self.report.save()
        if path:
            self.report = None
            return f"Report saved to: {path}"
        return "Report save failed — check permissions"
    
    def _parse_and_execute_tools(self, response: str) -> str:
        """Find tool calls in response and execute them inline."""
        lines = response.split("\n")
        new_lines = []
        for line in lines:
            stripped = line.strip()
            if stripped.startswith(("KALI:", "IDA:", "VAULT:", "SCRIPT:", "TARGET:", "PATTERN:", "RE:")):
                result = self._execute_tool(stripped)
                new_lines.append(f"[TOOL RESULT]\n{result}\n[/TOOL RESULT]")
            else:
                new_lines.append(line)
        return "\n".join(new_lines)
    
    def _execute_tool(self, tool_line: str) -> str:
        """Dispatch tool call to appropriate handler."""
        try:
            if tool_line.startswith("KALI:"):
                cmd = tool_line[5:].strip()
                result = self.executor.run(cmd)
                return f"Exit code: {result['exit_code']}\n{result['output']}"
            
            elif tool_line.startswith("IDA:DECOMPILE:"):
                addr = tool_line[14:].strip()
                result = self.ida.decompile(addr)
                if self.report:
                    self.report.add_section(
                        f"Decompiled Function at {addr}",
                        f"PHANTOM decompiled this function to readable C code:\n\n"
                        f"```c\n{result}\n```\n\n"
                        f"**How decompilation works:** IDA Pro reconstructs "
                        f"high-level C code from raw assembly instructions, "
                        f"making it much easier to understand program logic."
                    )
                    self.report.add_command(tool_line, result)
                return result
            
            elif tool_line.startswith("IDA:ASM:"):
                addr = tool_line[8:].strip()
                result = self.ida.get_assembly(addr)
                if self.report:
                    self.report.add_command(tool_line, result)
                return result
            
            elif tool_line == "IDA:FUNCTIONS":
                funcs = self.ida.list_functions()
                if not funcs:
                    result = "No functions found"
                else:
                    result = "\n".join([f"{f.get('name', 'unknown')} @ {f.get('address', '???')}" for f in funcs[:20]])
                if self.report:
                    self.report.add_command(tool_line, result)
                return result
            
            elif tool_line == "IDA:STRINGS":
                strings = self.ida.find_strings()
                if not strings:
                    result = "No strings found"
                else:
                    result = "\n".join([f"{s.get('value', '???')} @ {s.get('address', '???')}" for s in strings[:30]])
                if self.report:
                    self.report.add_section(
                        "String Analysis",
                        f"PHANTOM extracted strings from the binary.\n\n"
                        f"**Why strings matter:** Hard-coded strings often reveal "
                        f"passwords, encryption keys, C2 server addresses, "
                        f"error messages, and functionality clues.\n\n"
                        f"Found {len(strings)} strings total."
                    )
                    self.report.add_command(tool_line, result)
                return result
            
            elif tool_line.startswith("IDA:RENAME:"):
                parts = tool_line[11:].split(":", 1)
                if len(parts) == 2:
                    addr, name = parts
                    success = self.ida.rename(addr.strip(), name.strip())
                    result = "Renamed successfully" if success else "Rename failed"
                    if self.report and success:
                        self.report.add_rename(addr.strip(), f"sub_{addr.strip()}", name.strip(),
                                              "Identified by PHANTOM based on code analysis")
                    if self.report:
                        self.report.add_command(tool_line, result)
                    return result
                return "Usage: IDA:RENAME:<addr>:<name>"
            
            elif tool_line.startswith("IDA:XREFS:"):
                addr = tool_line[10:].strip()
                xrefs = self.ida.get_xrefs(addr)
                if not xrefs:
                    result = f"No cross-references found for {addr}"
                else:
                    lines = ["Called from:"]
                    for xref in xrefs[:20]:
                        lines.append(f"  {xref.get('from_address', '?')} ({xref.get('type', 'unknown')})")
                    result = "\n".join(lines)
                if self.report:
                    self.report.add_command(tool_line, result)
                return result
            
            elif tool_line.startswith("IDA:COMMENT:"):
                parts = tool_line[12:].split(":", 1)
                if len(parts) == 2:
                    addr, text = parts
                    success = self.ida.add_comment(addr.strip(), text.strip())
                    result = "Comment added" if success else "Comment failed"
                    if self.report and success:
                        self.report.add_comment(addr.strip(), text.strip())
                    if self.report:
                        self.report.add_command(tool_line, result)
                    return result
                return "Usage: IDA:COMMENT:<addr>:<text>"
            
            elif tool_line == "IDA:IMPORTS":
                imports = self.ida.list_imports()
                if not imports:
                    result = "No imports found"
                else:
                    lines = []
                    for imp in imports[:30]:
                        module = imp.get("module", "?")
                        name = imp.get("name", "?")
                        addr = imp.get("address", "?")
                        lines.append(f"{module}.{name} @ {addr}")
                    result = "\n".join(lines)
                if self.report:
                    self.report.add_command(tool_line, result)
                return result
            
            elif tool_line == "IDA:ANALYZE":
                analysis = self.ida.analyze_binary()
                result = analysis.get("summary", "Analysis failed")
                result += "\n\nFunctions (first 20):\n"
                for func in analysis.get("functions", [])[:20]:
                    result += f"  {func.get('name', '?')} @ {func.get('address', '?')}\n"
                result += f"\nImports: {len(analysis.get('imports', []))}"
                result += f"\nStrings: {len(analysis.get('strings', []))}"
                
                if self.report:
                    self.report.set_metadata(analysis.get("metadata", {}))
                    self.report.strings_found = analysis.get("strings", [])
                    self.report.imports_found = analysis.get("imports", [])
                    self.report.add_section(
                        "Initial Binary Analysis",
                        f"PHANTOM ran a full analysis of the binary.\n\n"
                        f"{analysis.get('summary', '')}\n\n"
                        f"**What this means:** The binary has "
                        f"{len(analysis.get('imports',[]))} imported functions which "
                        f"reveal its capabilities, and "
                        f"{len(analysis.get('strings',[]))} embedded strings which "
                        f"may contain passwords, URLs, or error messages."
                    )
                    self.report.add_command(tool_line, result)
                return result
            
            elif tool_line.startswith("IDA:PYTHON:"):
                code = tool_line[11:].strip()
                result = self.ida.execute_python(code)
                if self.report:
                    self.report.add_command(tool_line, result)
                return result
            
            elif tool_line.startswith("VAULT:SAVE:"):
                rest = tool_line[11:]
                parts = rest.split(":", 1)
                if len(parts) == 2:
                    topic, content = parts
                    success = self.vault.save(topic.strip(), content.strip())
                    return "Saved to memory" if success else "Save failed"
                return "Usage: VAULT:SAVE:<topic>:<content>"
            
            elif tool_line.startswith("VAULT:SEARCH:"):
                query = tool_line[13:].strip()
                return self.vault.inject(query) or "No matching memories found"
            
            elif tool_line.startswith("TARGET:UPDATE:"):
                parts = tool_line[14:].split(":", 2)
                if len(parts) == 3:
                    ip, field, value = parts
                    success = self.vault.upsert_target(ip.strip(), **{field.strip(): value.strip()})
                    return f"Target {ip} updated: {field}={value}" if success else "Target update failed"
                return "Usage: TARGET:UPDATE:<ip>:<field>:<value>"
            
            elif tool_line.startswith("TARGET:SHOW:"):
                ip = tool_line[12:].strip()
                target = self.vault.get_target(ip)
                if not target:
                    return f"No data for {ip} yet"
                lines = [f"TARGET: {ip}"]
                for k, v in target.items():
                    if v and k not in ["id", "last_seen"]:
                        lines.append(f"  {k}: {v}")
                return "\n".join(lines)
            
            elif tool_line.startswith("PATTERN:RECORD:"):
                parts = tool_line[15:].split(":", 1)
                if len(parts) == 2:
                    name, succeeded_str = parts
                    succeeded = succeeded_str.strip().lower() == "true"
                    cmd_history = str(self.history[-3:])[:200]
                    self.vault.record_attack(name.strip(), cmd_history, "general", succeeded)
                    return f"Pattern '{name}' recorded ({'success' if succeeded else 'failure'})"
                return "Usage: PATTERN:RECORD:<name>:<True/False>"
            
            elif tool_line.startswith("SCRIPT:"):
                lang = tool_line[7:].strip().lower()
                return f"```{lang}\n# Script generation requested for {lang}\n# (Full script would be generated by AI in next response)\n```"
            
            elif tool_line.startswith("RE:START:"):
                binary = tool_line[9:].strip()
                return self.start_re_session(binary)
            
            elif tool_line == "RE:SAVE":
                return self.save_re_report()
            
            return f"Unknown tool: {tool_line}"
        except Exception as e:
            return f"Tool execution error: {e}"