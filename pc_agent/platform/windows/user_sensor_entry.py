"""Fixed executable entrypoint for the interactive User Sensor."""

import sys

from pc_agent.platform.windows.user_sensor_runtime import main


if __name__ == "__main__":
    if sys.argv[1:] == ["--certificate-store-worker"]:
        from pc_agent.certificates.providers_worker import windows_interactive_user, worker_main

        raise SystemExit(worker_main(machine=False, user_session=windows_interactive_user))
    raise SystemExit(main())
