import argparse
import os

SHELLY_PWD_ENV_VAR = "SHELLY_PWD"


def add_auth_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--username", default="admin", help="Digest auth username (default: admin)")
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
    include_split_timeouts: bool = False,
) -> None:
    parser.add_argument(
        "--timeout",
        type=float,
        default=default_timeout,
        help=f"Default HTTP timeout in seconds (default: {default_timeout})",
    )
    if include_split_timeouts:
        parser.add_argument(
            "--connect-timeout",
            type=float,
            default=None,
            help="Connect timeout in seconds (default: same as --timeout)",
        )
        parser.add_argument(
            "--read-timeout",
            type=float,
            default=None,
            help="Read timeout in seconds (default: same as --timeout)",
        )


def add_verbose_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--verbose", action="store_true", help="Print detailed request/auth failure information")
