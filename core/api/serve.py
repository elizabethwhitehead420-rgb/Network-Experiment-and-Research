"""Local-by-default API server entry point."""

from __future__ import annotations

import os


def main() -> None:
    import uvicorn

    host = os.environ.get("OMNISWITCH_API_HOST", "127.0.0.1")
    port = int(os.environ.get("OMNISWITCH_API_PORT", "8080"))
    uvicorn.run("core.api.app:app", host=host, port=port, reload=False)


if __name__ == "__main__":
    main()
