"""HAProxyUI - free self-hosted HAProxy management panel."""
import os

# Set by the release build (Dockerfile ARG VERSION, from the GitHub release tag). "dev" = built from source.
__version__ = os.environ.get("HAPROXYUI_VERSION") or "dev"
