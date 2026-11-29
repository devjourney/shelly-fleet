import argparse
import os

SHELLY_PWD_ENV_VAR = "SHELLY_PWD"


def add_target_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "target",
        help=(
            "Device CSV file (e.g. devices.csv), single IP address, "
            "or device name/hostname (e.g. 192.168.1.50, Kettle, or shellyplug.local)"
        ),
    )


def add_device_arg(parser: argparse.ArgumentParser, *, target_word: str = "Shelly") -> None:
    parser.add_argument(
        "target",
        help=(
            f"IP address or device name/hostname of the {target_word} device "
            "(e.g. 192.168.1.50, Kettle, or shellyplug.local)"
        ),
    )


def add_auth_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--password",
        default=None,
        help=f"Digest auth password (falls back to {SHELLY_PWD_ENV_VAR} environment variable if omitted)",
    )


def resolve_password(password: str | None) -> str | None:
    if password is not None:
        return password
    return os.environ.get(SHELLY_PWD_ENV_VAR)


def add_timeout_args(
    parser: argparse.ArgumentParser,
    *,
    default_timeout: float = 4.0,
    default_connect_timeout: float | None = None,
    include_split_timeouts: bool = True,
) -> None:
    parser.add_argument(
        "--timeout",
        type=float,
        default=default_timeout,
        help=f"Default HTTP timeout in seconds (default: {default_timeout})",
    )
    if include_split_timeouts:
        connect_help = (
            f"Connect timeout in seconds (default: {default_connect_timeout})"
            if default_connect_timeout is not None
            else "Connect timeout in seconds (default: same as --timeout)"
        )
        parser.add_argument(
            "--connect-timeout",
            type=float,
            default=default_connect_timeout,
            help=connect_help,
        )
        parser.add_argument(
            "--read-timeout",
            type=float,
            default=None,
            help="Read timeout in seconds (default: same as --timeout)",
        )


def add_verbose_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Print detailed progress and HTTP/auth diagnostics to stderr",
    )
