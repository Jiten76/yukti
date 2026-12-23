"""Live agent loop - a real Claude agent whose run is judged by Yukti.

A real tool-calling agent works a self-contained sandbox task; each tool call is
emitted as an OTLP span (see ``otel``), and once the agent finishes the running Yukti
engine judges the spans through its real ingest route. The model genuinely chooses what to do; detection
never depends on that choice.
"""
