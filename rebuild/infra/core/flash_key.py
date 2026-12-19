"""Owner console only. No argument, file or environment key input."""
import getpass
import json
from pathlib import Path
import sys
import warnings

from adapters.secrets.flash import FlashKeys
from adapters.secrets.store import SecretValue


def main(argv=None, *, key_factory=FlashKeys):
    args = sys.argv[1:] if argv is None else argv
    if (len(args) != 3 or args[0] != "--profile" or not Path(args[1]).is_absolute()
            or args[2] not in ("enroll", "rotate", "remove", "recover", "status")):
        print("Usage: --profile ABSOLUTE_PATH enroll|rotate|remove|recover|status", file=sys.stderr)
        return 2
    action = args[2]

    def hidden_input():
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            value = getpass.getpass("New DeepSeek Flash key (hidden): ", stream=sys.stderr)
        try:
            return SecretValue(value.encode("ascii"))
        finally:
            value = None

    try:
        keys = key_factory(Path(args[1]))
        if action == "status":
            status = keys.status()
        else:
            if not sys.stdin.isatty() or not sys.stderr.isatty():
                print("An interactive owner terminal is required.", file=sys.stderr)
                return 2
            status = keys.change(action, hidden_input=hidden_input)
        print(json.dumps({"state": status.state, "generation": status.generation}))
        return 0 if status.state in ("ready", "unconfigured") else 1
    except (Exception, KeyboardInterrupt):
        print("Change unconfirmed. Check status before retrying. Stop active sends first. "
              "Recover discards unfinished staging or finishes local retirement.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
