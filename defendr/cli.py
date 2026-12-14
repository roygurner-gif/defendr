"""DefendR command-line interface.

    defendr siem [--host HOST] [--port PORT]
    defendr redteam --target HOST [--siem URL] [--continuous] [--interval N]
    defendr key
    defendr version
"""
import argparse
import sys

from defendr import __version__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="defendr",
        description="DefendR: AI-powered SIEM + red team toolkit for Apple Silicon.",
    )
    parser.add_argument("--version", action="version", version=f"defendr {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    siem = sub.add_parser("siem", help="Start the SIEM dashboard (blue team)")
    siem.add_argument("--host", default="0.0.0.0", help="Bind address (default: 0.0.0.0)")
    siem.add_argument("--port", type=int, default=None, help="Port (default: $DEFENDR_PORT or 8739)")

    # Red team deps are imported lazily so `defendr siem` never needs them loaded.
    from defendr import redteam
    rt = sub.add_parser("redteam", help="Run the MITRE ATT&CK attack suite against your own lab")
    redteam.add_arguments(rt)

    sub.add_parser("key", help="Print the SIEM API key (creates one if missing)")
    sub.add_parser("version", help="Print version and exit")
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "siem":
        from defendr import siem
        siem.run(host=args.host, port=args.port or siem.PORT)
    elif args.command == "redteam":
        from defendr import redteam
        redteam.run(args)
    elif args.command == "key":
        from defendr import siem
        print(siem.get_api_key())
    elif args.command == "version":
        print(f"defendr {__version__}")
    else:
        parser.print_help()
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
