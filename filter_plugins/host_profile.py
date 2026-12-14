"""Recompute the controller's allowlisted inputs before remote tasks run."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from host_profiles import SSH_FIELDS, review, validate_connection

# These are injected by Ansible before fact gathering on the pinned controller.
# Inventory-supplied ansible_* overrides are rejected before staging as well.
MAGIC = {
    "ansible_facts", "ansible_playbook_python", "ansible_config_file", "ansible_version",
    "ansible_check_mode", "ansible_diff_mode", "ansible_forks", "ansible_inventory_sources",
    "ansible_skip_tags", "ansible_run_tags", "ansible_verbosity", "ansible_limit",
}


def reviewed(name, values):
    validate_connection(name, (key for key in values if key not in MAGIC))
    fields = SSH_FIELDS | {"server_profile", "server_deploy_user", "server_adopt_deploy_user",
                           "server_pi_backup_storage", "server_pi_backup_mount"}
    selected = {k: values[k] for k in fields if k in values}
    return review((name, selected.get("ansible_host", name), int(selected.get("ansible_port", 22)), selected))


class FilterModule:
    def filters(self):
        return {"host_review": reviewed}
