"""Retain operator reports and diagnostics using Ansible's own output renderer."""

from ansible.plugins.callback.default import CallbackModule as DefaultCallback

DOCUMENTATION = """
    name: server_compact
    type: stdout
    short_description: Show changes, reports and diagnostics for interactive server commands
    extends_documentation_fragment:
      - default_callback
      - result_format_callback
"""


class CallbackModule(DefaultCallback):
    CALLBACK_NAME = "server_compact"

    def v2_runner_on_ok(self, result):
        # The default callback also treats debug reports as ordinary OK tasks.
        # Let it render all visible results, including no_log and loop handling.
        task = result.task
        action = task.action.rsplit(".", 1)[-1]
        report = action == "debug" or (action == "assert" and "success_msg" in task.args)
        if report or result.result.get("changed") or self._display.verbosity:
            return super().v2_runner_on_ok(result)
        self._handle_warnings_and_exception(result)
