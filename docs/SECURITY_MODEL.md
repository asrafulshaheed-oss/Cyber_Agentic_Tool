# Security Model
1. Scope: explicit allowlist only (IPs/CIDRs/domains/URLs/localhost flag/window/exclusions). Public targets never assumed authorized. ScopeManager.require() runs before every network adapter.
2. PrivilegeGuard P0-P4 deterministic: P0/P1 auto within scope; P2 restricted only; P3 (root-capable: sudo/doas/pkexec/runuser/su, system mods) needs explicit approval; P4 (rm/mkfs/dd/iptables/systemctl...) denied by default. LLM cannot override.
3. Execution: argv arrays only, no shell=True, scrubbed env, timeouts+kills, output byte caps, audit every run, emergency STOP file/event.
4. Secrets: env/.env only, never logged/reported/returned; redact() applied; config command prints provider names only. Notebook hard-coded keys flagged for rotation, never copied.
5. Untrusted content: tool/web output wrapped via wrap_untrusted(); instructions inside are inert; findings need evidence refs to validate.
6. Installer: no arbitrary scripts/downloads execution; sha256 verify; third-party repos never auto-added; passwords handled only by OS prompt on inherited tty.
7. Prohibited: stealth/persistence/credential theft/destructive payloads/ransomware/unauthorized lateral movement/exfiltration — policy denies + audits. Tests: test_scope_rules, test_privilege_guard_and_policy, test_redact_and_untrusted_framing, supervisor stop.
