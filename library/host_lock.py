#!/usr/bin/python
"""A crash-bounded lease on the target, with serialized conditional release."""

import fcntl
import json
import os
from pathlib import Path
import time
import tempfile

from ansible.module_utils.basic import AnsibleModule


def lease(path, owner, release, now, verify=False):
    # /run is root-owned tmpfs, reset at boot. Never unlink the locked inode.
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    state = path.with_suffix(".lease")
    with os.fdopen(fd, "r+"):
        fcntl.flock(fd, fcntl.LOCK_EX)
        data = state.read_text() if state.exists() else ""
        if verify:
            if not data:
                raise ValueError("Missing host-apply lease.")
            active, expires = json.loads(data)
            if active != owner or now >= expires:
                raise ValueError("Invalid or expired host-apply lease.")
            return
        if data:
            active, expires = json.loads(data)
            if release and active != owner:
                return
            if not release and now < expires:
                raise ValueError("Another host-apply holds the lease. Retry after completion or expiry (up to one hour).")
        if release:
            state.unlink(missing_ok=True)
        else:
            with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as stream:
                json.dump([owner, now + 3600], stream)
            os.replace(stream.name, state)


def main():
    module = AnsibleModule(argument_spec=dict(owner=dict(required=True), release=dict(type="bool", default=False),
                                             verify=dict(type="bool", default=False)))
    try:
        lease(Path("/run/server-host-apply.lock"), module.params["owner"], module.params["release"], time.monotonic(),
              module.params["verify"])
    except (OSError, ValueError) as error:
        module.fail_json(msg=str(error))
    module.exit_json(changed=False)


if __name__ == "__main__":
    main()
