"""Child process for the production tests: the real app under uvicorn, configured
the way an operator would (environment variables only)."""

from __future__ import annotations

import sys


def main() -> None:
    import uvicorn

    from yukti.core.policy.base import Decision
    from yukti.serve.api import create_app

    app = create_app(run_simulator=False, unbound_agent_decision=Decision.GATE)
    uvicorn.run(app, host="127.0.0.1", port=int(sys.argv[1]), log_level="error", access_log=False)


if __name__ == "__main__":
    main()
