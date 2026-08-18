"""Proton Pass secret-source plugin for Hermes Agent."""


def register(ctx) -> None:
    try:
        from .protonpass import ProtonPassSource
    except ImportError:  # loaded as a loose directory, not a package
        from protonpass import ProtonPassSource
    ctx.register_secret_source(ProtonPassSource())
