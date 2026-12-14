"""Verify the interactive callback against the controller's actual Ansible version."""

import os
from pathlib import Path
import pty
import select
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import container_cli


class CompactOutputTests(unittest.TestCase):
    def play(self, compact):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, ANSIBLE_NOCOLOR="1"):
            os.environ["TEST_VALUE"] = "PRIVATE_FIXTURE"
            root = Path(directory)
            (root / "library").mkdir()
            (root / "library" / "fixture_notice.py").write_text("""#!/usr/bin/python
from ansible.module_utils.basic import AnsibleModule
module = AnsibleModule(argument_spec={})
module.warn('fixture warning')
module.exit_json(changed=False)
""")
            (root / "included.yml").write_text("""
- name: Display the report
  ansible.builtin.debug:
    msg: "diagnostic result"
""")
            playbook = root / "probe.yml"
            playbook.write_text("""
- hosts: localhost
  connection: local
  gather_facts: false
  tasks:
    - name: Routine success
      ansible.builtin.set_fact:
        example: true
    - name: Routine skip
      ansible.builtin.debug:
        msg: ignored
      when: false
    - name: Load tasks
      ansible.builtin.include_tasks: included.yml
    - name: Check a custom success notice
      ansible.builtin.assert:
        that: example
        success_msg: "verify from a connected peer"
    - name: Demonstrate a change
      ansible.builtin.set_fact:
        example: false
      changed_when: true
    - name: Warning on an unchanged result
      fixture_notice:
    - name: Private task
      ansible.builtin.debug:
        msg: "{{ lookup('ansible.builtin.env', 'TEST_VALUE') }}"
      no_log: true
    - name: Show a failed task
      ansible.builtin.fail:
        msg: "failure details"
""")
            os.environ["WG_COMPACT"] = "1" if compact else "0"
            container_cli.configure_output()
            result = subprocess.run(["ansible-playbook", "-i", "localhost,", str(playbook)],
                                    capture_output=True, text=True, timeout=60, cwd=ROOT)
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 2, output)
            self.assertNotIn("PRIVATE_FIXTURE", output)
            self.assertNotIn("Failure using", output)
            for message in ("diagnostic result", "verify from a connected peer", "Demonstrate a change",
                            "fixture warning", "Show a failed task", "failure details", "failed=1"):
                self.assertIn(message, output)
            return output

    def test_ansible_honors_plain_output_on_a_terminal(self):
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        with tempfile.TemporaryDirectory() as directory:
            playbook = Path(directory) / "report.yml"
            playbook.write_text("""
- hosts: localhost
  gather_facts: false
  tasks:
    - ansible.builtin.debug:
        msg: "report fixture"
""")
            for compact, plain in (("1", False), ("1", True), ("0", True)):
                with self.subTest(compact=compact, plain=plain), patch.dict(os.environ, TERM="xterm", WG_COMPACT=compact):
                    for key in ("ANSIBLE_NOCOLOR", "ANSIBLE_FORCE_COLOR", "WG_PLAIN", "NO_COLOR"):
                        os.environ.pop(key, None)
                    if plain:
                        os.environ["NO_COLOR"] = "1"
                    with patch.object(sys.stdout, "isatty", return_value=True):
                        container_cli.configure_output()
                    subprocess.run(["ansible-playbook", "-i", "localhost,", str(playbook)], cwd=ROOT,
                                   stdout=slave, stderr=slave, timeout=30, check=True)
                    output = bytearray()
                    while select.select([master], [], [], 0.1)[0]:
                        output.extend(os.read(master, 4096))
                    self.assertIn(b"report fixture", output)
                    self.assertEqual(b"\033[" in output, not plain, output)

    def test_vpn_summary_colors_and_errors_with_real_ansible(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / "probe.py"
            script.write_text("""import sys
if '--summary' not in sys.argv:
    print('FULL FIREWALL TABLE')
print('1 passed · 1 warning · 1 failed')
print('[PASS] WireGuard service: active')
print('[WARN] Client handshakes: idle')
print('[FAIL] IPv4 forwarding: 0')
print('  Next: Restore forwarding.')
sys.exit(1)
""")
            plays = yaml.safe_load((ROOT / "server_debug_vpn.yml").read_text())
            plays[0].update(hosts="all", become=False, connection="local")
            action = plays[0]["tasks"][0]["ansible.builtin.script"]
            action["cmd"] = action["cmd"].replace("files/wireguard_diagnostics.py", str(script))
            action["executable"] = sys.executable
            playbook = root / "probe.yml"
            playbook.write_text(yaml.safe_dump(plays))
            for summary, color in ((True, False), (True, True), (False, False)):
                with self.subTest(summary=summary, color=color), patch.dict(os.environ, WG_COMPACT="1"):
                    os.environ["WG_VPN_SUMMARY"] = "1" if summary else "0"
                    container_cli.configure_output()
                    if color:
                        os.environ.pop("ANSIBLE_NOCOLOR", None)
                        os.environ.pop("NO_COLOR", None)
                        os.environ["ANSIBLE_FORCE_COLOR"] = "1"
                    result = subprocess.run(["ansible-playbook", "-i", "fixture,", str(playbook)],
                                            capture_output=True, text=True, timeout=30, cwd=ROOT)
                    output = result.stdout + result.stderr
                    self.assertEqual(result.returncode, 2, output)
                    self.assertIn("[FAIL] IPv4 forwarding", output)
                    self.assertIn("Next: Restore forwarding", output)
                    self.assertEqual("FULL FIREWALL TABLE" in output, not summary)
                    self.assertEqual("PLAY RECAP" in output, not summary)
                    if summary:
                        self.assertIn("VPN health · fixture", output)
                        self.assertEqual(output.count("[FAIL] IPv4 forwarding"), 1)
                        self.assertIn("diagnostic exit code 1", output)
                        self.assertEqual("\033[" in output, color)
                        if color:
                            for code, label in ((32, "PASS"), (33, "WARN"), (31, "FAIL")):
                                self.assertIn(f"\033[0;{code}m[{label}]", output)

    def test_ad_hoc_checks_still_show_command_output(self):
        with patch.dict(os.environ, WG_COMPACT="1"):
            container_cli.configure_output()
            result = subprocess.run(["ansible", "-i", "localhost,", "localhost", "-c", "local",
                                     "-m", "ansible.builtin.shell", "-a", "echo update-status"],
                                    capture_output=True, text=True, timeout=60, cwd=ROOT, check=True)
            self.assertIn("update-status", result.stdout)

    def test_interactive_mode_hides_only_routine_events(self):
        output = self.play(compact=True)
        for marker in ("Routine success", "Routine skip", "Load tasks", "included:", "DSA is deprecated"):
            self.assertNotIn(marker, output)

    def test_normal_callback_preserves_existing_output(self):
        output = self.play(compact=False)
        for marker in ("Routine success", "Routine skip", "Load tasks", "included:"):
            self.assertIn(marker, output)
