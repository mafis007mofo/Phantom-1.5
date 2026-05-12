import os
import sqlite3
import threading
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "phantom_vault.db")

class Vault:
    """Persistent SQLite memory for findings across sessions."""
    
    def __init__(self):
        self.lock = threading.Lock()
        self._init_db()
    
    def _init_db(self):
        """Create tables if not exists."""
        try:
            with sqlite3.connect(DB_PATH, check_same_thread=False) as conn:
                # Original memories table
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS memories (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        topic TEXT NOT NULL,
                        content TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    )
                """)
                # New targets table
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS targets (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ip TEXT NOT NULL,
                        hostname TEXT,
                        ports TEXT,
                        services TEXT,
                        vulnerabilities TEXT,
                        credentials TEXT,
                        notes TEXT,
                        last_seen TEXT NOT NULL
                    )
                """)
                # New attack patterns table
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS attack_patterns (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        pattern_name TEXT NOT NULL,
                        commands TEXT NOT NULL,
                        target_type TEXT,
                        success_rate REAL DEFAULT 0.0,
                        times_used INTEGER DEFAULT 0,
                        times_succeeded INTEGER DEFAULT 0,
                        last_used TEXT,
                        notes TEXT
                    )
                """)
                conn.commit()
        except Exception as e:
            print(f"[PHANTOM VAULT ERROR] _init_db failed: {e}")
    
    def save(self, topic: str, content: str) -> bool:
        """Insert row with current ISO timestamp."""
        try:
            with self.lock:
                with sqlite3.connect(DB_PATH, check_same_thread=False) as conn:
                    ts = datetime.now().isoformat()
                    conn.execute(
                        "INSERT INTO memories (topic, content, created_at) VALUES (?, ?, ?)",
                        (topic, content, ts)
                    )
                    conn.commit()
            return True
        except Exception as e:
            print(f"[PHANTOM VAULT ERROR] save failed: {e}")
            return False
    
    def search(self, query: str, limit: int = 5) -> list:
        """Search memories by topic or content."""
        try:
            with sqlite3.connect(DB_PATH, check_same_thread=False) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.execute(
                    "SELECT id, topic, content FROM memories WHERE topic LIKE ? OR content LIKE ? LIMIT ?",
                    (f"%{query}%", f"%{query}%", limit)
                )
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            print(f"[PHANTOM VAULT ERROR] search failed: {e}")
            return []
    
    def recent(self, limit: int = 5) -> list:
        """Return most recent N entries."""
        try:
            with sqlite3.connect(DB_PATH, check_same_thread=False) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.execute(
                    "SELECT id, topic, content FROM memories ORDER BY id DESC LIMIT ?",
                    (limit,)
                )
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            print(f"[PHANTOM VAULT ERROR] recent failed: {e}")
            return []
    
    def count(self) -> int:
        """Return total row count."""
        try:
            with sqlite3.connect(DB_PATH, check_same_thread=False) as conn:
                cursor = conn.execute("SELECT COUNT(*) FROM memories")
                return cursor.fetchone()[0]
        except Exception as e:
            print(f"[PHANTOM VAULT ERROR] count failed: {e}")
            return 0
    
    def inject(self, query: str) -> str:
        """Search and format top 3 results for context injection."""
        results = self.search(query, limit=3)
        if not results:
            return ""
        lines = []
        for r in results:
            content_preview = r["content"][:200] + ("..." if len(r["content"]) > 200 else "")
            lines.append(f"MEMORY: {r['topic']} — {content_preview}")
        return "\n".join(lines)
    
    def upsert_target(self, ip: str, **kwargs) -> bool:
        """Update existing target or insert new one with provided fields."""
        try:
            with self.lock:
                with sqlite3.connect(DB_PATH, check_same_thread=False) as conn:
                    # Check if target exists
                    cursor = conn.execute("SELECT * FROM targets WHERE ip = ?", (ip,))
                    existing = cursor.fetchone()
                    
                    ts = datetime.now().isoformat()
                    
                    if existing:
                        # Update existing - append to comma-separated fields
                        update_parts = []
                        update_values = []
                        
                        for field, new_value in kwargs.items():
                            if field in ["ports", "services", "vulnerabilities", "credentials"]:
                                # Append to existing comma-separated values
                                cursor = conn.execute(f"SELECT {field} FROM targets WHERE ip = ?", (ip,))
                                old_value = cursor.fetchone()[0] or ""
                                if old_value:
                                    combined = f"{old_value},{new_value}"
                                else:
                                    combined = new_value
                                update_parts.append(f"{field} = ?")
                                update_values.append(combined)
                            else:
                                # Regular update
                                update_parts.append(f"{field} = ?")
                                update_values.append(new_value)
                        
                        update_parts.append("last_seen = ?")
                        update_values.append(ts)
                        update_values.append(ip)
                        
                        sql = f"UPDATE targets SET {', '.join(update_parts)} WHERE ip = ?"
                        conn.execute(sql, update_values)
                    else:
                        # Insert new
                        fields = ["ip", "last_seen"] + list(kwargs.keys())
                        values = [ip, ts] + list(kwargs.values())
                        placeholders = ", ".join(["?"] * len(fields))
                        sql = f"INSERT INTO targets ({', '.join(fields)}) VALUES ({placeholders})"
                        conn.execute(sql, values)
                    
                    conn.commit()
            return True
        except Exception as e:
            print(f"[PHANTOM VAULT ERROR] upsert_target failed: {e}")
            return False
    
    def get_target(self, ip: str) -> dict:
        """Return full target row as dict or empty dict if not found."""
        try:
            with sqlite3.connect(DB_PATH, check_same_thread=False) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.execute("SELECT * FROM targets WHERE ip = ?", (ip,))
                row = cursor.fetchone()
                return dict(row) if row else {}
        except Exception as e:
            print(f"[PHANTOM VAULT ERROR] get_target failed: {e}")
            return {}
    
    def list_targets(self) -> list:
        """Return all targets ordered by last_seen DESC."""
        try:
            with sqlite3.connect(DB_PATH, check_same_thread=False) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.execute("SELECT * FROM targets ORDER BY last_seen DESC")
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            print(f"[PHANTOM VAULT ERROR] list_targets failed: {e}")
            return []
    
    def inject_target(self, ip: str) -> str:
        """Format target info for context injection (max 400 chars)."""
        target = self.get_target(ip)
        if not target:
            return ""
        result = f"TARGET {ip}: ports={target.get('ports', '?')} services={target.get('services', '?')} vulns={target.get('vulnerabilities', 'none')} creds={target.get('credentials', 'none')}"
        return result[:400]
    
    def record_attack(self, pattern_name: str, commands: str, target_type: str, succeeded: bool) -> bool:
        """Record attack pattern execution and update success rate."""
        try:
            with self.lock:
                with sqlite3.connect(DB_PATH, check_same_thread=False) as conn:
                    # Check if pattern exists
                    cursor = conn.execute(
                        "SELECT times_used, times_succeeded FROM attack_patterns WHERE pattern_name = ?",
                        (pattern_name,)
                    )
                    existing = cursor.fetchone()
                    
                    ts = datetime.now().isoformat()
                    
                    if existing:
                        # Update existing
                        times_used = existing[0] + 1
                        times_succeeded = existing[1] + (1 if succeeded else 0)
                        success_rate = times_succeeded / times_used
                        
                        conn.execute(
                            "UPDATE attack_patterns SET times_used = ?, times_succeeded = ?, success_rate = ?, last_used = ? WHERE pattern_name = ?",
                            (times_used, times_succeeded, success_rate, ts, pattern_name)
                        )
                    else:
                        # Insert new
                        times_used = 1
                        times_succeeded = 1 if succeeded else 0
                        success_rate = times_succeeded / times_used
                        
                        conn.execute(
                            "INSERT INTO attack_patterns (pattern_name, commands, target_type, success_rate, times_used, times_succeeded, last_used) VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (pattern_name, commands, target_type, success_rate, times_used, times_succeeded, ts)
                        )
                    
                    conn.commit()
            return True
        except Exception as e:
            print(f"[PHANTOM VAULT ERROR] record_attack failed: {e}")
            return False
    
    def get_best_attacks(self, target_type: str = None, limit: int = 5) -> list:
        """Return top attack patterns ordered by success rate and usage."""
        try:
            with sqlite3.connect(DB_PATH, check_same_thread=False) as conn:
                conn.row_factory = sqlite3.Row
                
                if target_type:
                    cursor = conn.execute(
                        "SELECT * FROM attack_patterns WHERE target_type = ? ORDER BY success_rate DESC, times_used DESC LIMIT ?",
                        (target_type, limit)
                    )
                else:
                    cursor = conn.execute(
                        "SELECT * FROM attack_patterns ORDER BY success_rate DESC, times_used DESC LIMIT ?",
                        (limit,)
                    )
                
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            print(f"[PHANTOM VAULT ERROR] get_best_attacks failed: {e}")
            return []
    
    def inject_patterns(self, context: str) -> str:
        """Search attack patterns and format top 3 for context injection."""
        try:
            with sqlite3.connect(DB_PATH, check_same_thread=False) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.execute(
                    "SELECT * FROM attack_patterns WHERE pattern_name LIKE ? OR notes LIKE ? ORDER BY success_rate DESC LIMIT 3",
                    (f"%{context}%", f"%{context}%")
                )
                results = [dict(row) for row in cursor.fetchall()]
                
                if not results:
                    return ""
                
                lines = []
                for p in results:
                    cmd_preview = p['commands'][:150] + ("..." if len(p['commands']) > 150 else "")
                    lines.append(
                        f"PATTERN {p['pattern_name']} (success={p['success_rate']:.0%}, used={p['times_used']}x): {cmd_preview}"
                    )
                return "\n".join(lines)
        except Exception as e:
            print(f"[PHANTOM VAULT ERROR] inject_patterns failed: {e}")
            return ""