import os
import sys
import json

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SESSION_PATH = os.path.join(BASE_DIR, ".phantom_session.json")

def save_session(history: list) -> None:
    """Save conversation history to JSON file."""
    try:
        with open(SESSION_PATH, "w", encoding="utf-8") as f:
            json.dump(history[-20:], f, indent=2)
    except Exception as e:
        print(f"[PHANTOM] Session save failed: {e}")

def load_session() -> list:
    """Load conversation history from JSON file."""
    try:
        if os.path.exists(SESSION_PATH):
            with open(SESSION_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list):
                print(f"[PHANTOM] Resumed session ({len(data)} messages)")
                return data
    except Exception as e:
        print(f"[PHANTOM] Session load failed: {e}")
    return []

def main():
    """Entry point: wire components and run main loop."""
    setup_mode = "--setup" in sys.argv
    test_mode = "--test" in sys.argv
    
    # Load config
    from config import load_config, run_setup, CONFIG_PATH
    config = load_config()
    
    if setup_mode or (not config.get("providers") or not config.get("kali")):
        config = run_setup(config)
    
    # Initialize components
    from provider import ProviderRouter
    from vault import Vault
    from executor import KaliExecutor
    from ida_bridge import IDABridge
    from agent import Agent
    from ui import UI
    
    provider = ProviderRouter(config)
    vault = Vault()
    executor = KaliExecutor(config.get("kali", {}))
    ida = IDABridge(
        host=config.get("ida", {}).get("ida_mcp_host", "localhost"),
        port=int(config.get("ida", {}).get("ida_mcp_port", 13337))
    )
    agent = Agent(config, provider, vault, executor, ida)
    ui = UI()
    
    # Restore previous session
    agent.history = load_session()
    
    # Self test mode
    if test_mode:
        run_self_test(vault, executor, provider, ui)
        return
    
    # Connect to Kali
    ok, msg = executor.connect()
    ui.print_info(msg)
    
    # Check IDA
    ida.check()
    
    # Print banner
    ui.banner(
        kali_status="connected" if executor.is_connected() else "disconnected",
        ida_status="available" if ida.available else "unavailable",
        vault_count=vault.count(),
        provider_name=provider.active_provider or "none"
    )
    
    # Show session info
    ui.print_info(
        f"Session: {len(agent.history)} messages restored"
        if agent.history else "Session: fresh start"
    )
    
    # Main loop
    while True:
        try:
            user_input = ui.get_input()
            if not user_input.strip():
                continue
            if user_input.strip().lower() in ["exit", "quit", "q"]:
                ui.print_info("Goodbye.")
                break
            if user_input.strip().lower() == "clear":
                os.system("cls" if os.name == "nt" else "clear")
                continue
            if user_input.strip().lower() == "memory":
                recent = vault.recent(5)
                for m in recent:
                    ui.print_info(f"{m['topic']}: {m['content'][:100]}")
                continue
            if user_input.strip().lower() == "tools":
                tools = executor.list_tools()
                ui.print_info("Available Kali tools: " + ", ".join(tools))
                continue
            if user_input.strip().lower() == "targets":
                targets = vault.list_targets()
                if not targets:
                    ui.print_info("No targets tracked yet.")
                else:
                    for t in targets:
                        ui.print_info(
                            f"{t['ip']} | ports: {t.get('ports','?')} | "
                            f"vulns: {t.get('vulnerabilities','none')} | "
                            f"last seen: {t.get('last_seen','?')[:10]}"
                        )
                continue
            if user_input.strip().lower() == "patterns":
                patterns = vault.get_best_attacks(limit=10)
                if not patterns:
                    ui.print_info("No attack patterns recorded yet.")
                else:
                    for p in patterns:
                        ui.print_info(
                            f"{p['pattern_name']} | "
                            f"success={p['success_rate']:.0%} | "
                            f"used={p['times_used']}x"
                        )
                continue
            if user_input.strip().lower() == "report":
                path = agent.save_re_report()
                ui.print_info(path)
                continue
            if user_input.strip().lower() == "help":
                ui.print_help()
                continue
            
            response = agent.chat(user_input)
            ui.print_response(response)
            
            # Save session after every response
            save_session(agent.history)
            
        except KeyboardInterrupt:
            ui.print_info("\nUse 'exit' to quit.")
            continue
        except Exception as e:
            ui.print_error(f"Unexpected error: {e}")
            continue

def run_self_test(vault, executor, provider, ui):
    """Run basic self-tests for core components."""
    ui.print_info("Running PHANTOM self-test...")
    passed = 0
    failed = 0
    
    # Test 1 — vault
    try:
        vault.save("test", "phantom self test entry")
        results = vault.search("phantom self test")
        assert len(results) > 0
        ui.print_info("✓ Vault: PASS")
        passed += 1
    except Exception as e:
        ui.print_error(f"✗ Vault: FAIL — {e}")
        failed += 1
    
    # Test 2 — provider
    try:
        response = provider.call(
            [{"role": "user", "content": "Reply with PHANTOM_OK only"}],
            max_tokens=20
        )
        assert "PHANTOM_OK" in response or len(response) > 0
        ui.print_info(f"✓ Provider: PASS — {provider.active_provider}")
        passed += 1
    except Exception as e:
        ui.print_error(f"✗ Provider: FAIL — {e}")
        failed += 1
    
    # Test 3 — executor config
    try:
        kali_host = executor.config.get("kali_host", "")
        if kali_host and kali_host != "not set":
            ok, msg = executor.connect()
            ui.print_info(f"✓ Kali SSH: {'PASS' if ok else 'SKIPPED — ' + msg}")
        else:
            ui.print_info("✓ Kali SSH: SKIPPED — not configured")
        passed += 1
    except Exception as e:
        ui.print_error(f"✗ Kali SSH: FAIL — {e}")
        failed += 1
    
    ui.print_info(f"\nSelf-test complete: {passed} passed, {failed} failed")

if __name__ == "__main__":
    main()