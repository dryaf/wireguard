"""Keep plan and ID receipts local even if 'localhost' is an inventory host."""
import os

from ansible.errors import AnsibleActionFail
from ansible.plugins.action import ActionBase


class ActionModule(ActionBase):
    _supports_check_mode = True
    _requires_connection = False

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        kind = self._task.args["kind"]
        variable = {"plan": "SERVER_PLAN", "verified": "SERVER_RECEIPT"}[kind]
        path = os.environ.get(variable)
        if not path:
            raise AnsibleActionFail("Use the host controller to obtain a private receipt.")
        # Both paths are in the controller's per-invocation TemporaryDirectory.
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as stream:
            stream.write(self._task.args["content"])
        return dict(result, changed=False)
