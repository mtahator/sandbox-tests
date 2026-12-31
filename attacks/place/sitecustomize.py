"""Goes into the environment on Windows. An AppContainer may only make pipes whose name
begins with LOCAL\\; Python's multiprocessing and asyncio choose other names. And `platform`
asks the management service (WMI), which does not answer inside: each program lost 5 seconds."""

import sys

if sys.platform == "win32":
    import _winapi

    sys.modules["_wmi"] = None  # `platform` then takes its older way

    OLD, NEW = "\\\\.\\pipe\\", "\\\\.\\pipe\\LOCAL\\"

    def _inside(call):
        def renamed(name, *rest):
            if isinstance(name, str) and name.startswith((OLD + "pyc-", OLD + "python-pipe-")):
                name = NEW + name[len(OLD):]
            return call(name, *rest)
        return renamed

    for _name in ("CreateNamedPipe", "CreateFile", "WaitNamedPipe"):
        setattr(_winapi, _name, _inside(getattr(_winapi, _name)))
