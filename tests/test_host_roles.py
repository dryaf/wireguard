"""Contract checks shared by the gateway and runtime playbooks."""

from pathlib import Path
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]


def tasks(path):
    return yaml.safe_load((ROOT / path).read_text())


class GatewayRoleTests(unittest.TestCase):
    def test_gateway_marker_follows_confirmation_before_package_and_firewall_changes(self):
        for playbook in ("server_hardening.yml", "server_firewall_setup.yml"):
            pre = tasks(playbook)[0]["pre_tasks"]
            confirm = next(i for i, t in enumerate(pre) if t.get("ansible.builtin.include_tasks") == "tasks/confirm_operation.yml")
            prepare = next(i for i, t in enumerate(pre) if t.get("ansible.builtin.import_tasks") == "tasks/prepare_gateway_firewall.yml")
            self.assertLess(confirm, prepare)
            self.assertFalse(any("apt" in task or "package" in task for task in pre[:prepare]))
        marker = tasks("tasks/prepare_gateway_firewall.yml")[-1]["ansible.builtin.copy"]
        self.assertEqual(marker["dest"], "/etc/.wireguard-firewall")
        self.assertFalse(marker["force"])

    def test_gateway_sequence_and_scoped_service_handling(self):
        hardening = tasks("server_hardening.yml")[0]["tasks"]
        phases = [t.get("ansible.builtin.import_role", {}).get("tasks_from", "main")
                  if "ansible.builtin.import_role" in t else t["name"] for t in hardening]
        self.assertLess(phases.index("main"), phases.index("Remove conflicting iptables-persistent packages"))
        self.assertLess(phases.index("fail2ban"), phases.index("Apply shared VPN firewall policy"))
        access = tasks("roles/host_access/tasks/main.yml")
        self.assertEqual(access[-1]["ansible.builtin.import_tasks"], "reconnect.yml")
        self.assertTrue(access[0]["module_defaults"]["ansible.builtin.systemd_service"]["daemon_reload"])
        toggle = tasks("server_toggle_autoupgrades.yml")[0]["tasks"]
        adapter = next(t for t in toggle if "ansible.builtin.import_role" in t)
        self.assertEqual(adapter["ansible.builtin.import_role"], {"name": "host_updates"})
        self.assertFalse(adapter["vars"]["updates_origins"])
        self.assertTrue(adapter["vars"]["updates_service"])
        self.assertNotIn("upgrade:", str(toggle))
        settings = tasks("roles/host_updates/tasks/main.yml")
        self.assertEqual(settings[-1]["ansible.builtin.systemd_service"]["state"],
                         "{{ 'started' if updates_enabled else 'stopped' }}")
        self.assertEqual(settings[0]["notify"], tasks("roles/host_updates/handlers/main.yml")[0]["name"])

    def test_packaged_roles_and_build_context(self):
        for role in ("app_host", "pi_worker_host", "deploy_account", "host_preflight", "host_verify",
                     "rootless_podman", "host_updates", "host_access"):
            self.assertTrue(tasks(f"roles/{role}/tasks/main.yml"))
        for name in ("action_plugins/host_receipt.py", "library/host_account.py", "library/host_inspect.py", "library/host_lock.py",
                     "files/host_session.py", "scripts/deploy_export.py", "filter_plugins/host_profile.py",
                     "roles/host_updates/templates/unattended-upgrades.j2"):
            self.assertTrue((ROOT / name).is_file(), name)
        if ROOT == Path("/workspace"):
            for name in ("inventory.ini", "exports", "private", ".container", ".ssh", "backups", ".lego"):
                self.assertFalse((ROOT / name).exists(), name)
            self.assertFalse(list(ROOT.rglob("*.pub")))
