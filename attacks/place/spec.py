"""What a place is asked to hold. Shared by all three places."""

from dataclasses import dataclass, field


@dataclass
class Spec:
    args: list                                    # the program first, by its full path
    folder: str                                   # the run's folder: code/ in/ out/ tmp/
    environment: str = ""                         # folder of the libraries, read-only
    libraries: list = field(default_factory=list)  # more folders of that kind, at the path that they have
    env: dict = field(default_factory=dict)       # added to the least that the system needs
    extra_read: list = field(default_factory=list)  # one more mount; used by a planted fault
    sockets: bool = False                         # may the program open sockets of its own?
    capabilities: list = field(default_factory=list)  # Windows only; used by a planted fault
    memory: int = 0                               # bytes, all processes together; 0: no cap
    processes: int = 0
    cpus: float = 0
    disk: int = 0                                 # bytes; only the helper holds this one
    seconds: float = 0                            # only the helper holds this one
    left_open: list = field(default_factory=list)  # descriptors or handles the supervisor forgot
    log: str = ""                                 # file for output; empty: pipes
    before_start: object = None                   # called with the run before its program starts
    without: frozenset = frozenset()              # protections taken out, for the planted faults
