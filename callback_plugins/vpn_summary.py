"""Plain lines for the vpn-check playbook, with terminal colors from Ansible."""

from ansible.plugins.callback.minimal import CallbackModule as MinimalCallback

DOCUMENTATION = """
    name: vpn_summary
    type: stdout
    short_description: Render the VPN health report and preserve Ansible errors
    extends_documentation_fragment:
      - result_format_callback
"""


class CallbackModule(MinimalCallback):
    CALLBACK_NAME = "vpn_summary"

    def v2_runner_on_ok(self, result):
        self._handle_warnings_and_exception(result)
        if result.task.action.rsplit(".", 1)[-1] != "debug" or result.task.no_log:
            return
        lines = result.result.get("msg", [])
        if not isinstance(lines, list) or not lines:
            return
        self._display.display(f"VPN health · {result.host.get_name()}", color="cyan")
        colors = {"[PASS]": "green", "[WARN]": "yellow", "[FAIL]": "red"}
        for line in lines:
            self._display.display(line, color=colors.get(line.partition(" ")[0]))

    def v2_runner_on_failed(self, result, ignore_errors=False):
        if result.task.action.rsplit(".", 1)[-1] == "assert" and not result.task.no_log and result.result.get("msg"):
            self._handle_warnings_and_exception(result)
            self._display.display(result.result["msg"].strip(), color="red", stderr=True)
            return
        super().v2_runner_on_failed(result, ignore_errors)
