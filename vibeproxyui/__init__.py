"""VibeProxyUI - free self-hosted HAProxy management panel."""
import os

# Set by the release build (Dockerfile ARG VERSION, from the GitHub release tag). "dev" = built from source.
__version__ = os.environ.get("VIBEPROXYUI_VERSION") or "dev"
