"""External service integrations.

Each integration registers its tools as gateway adapters and reuses the central
authorization, approval, audit, and rate-limiting architecture. Integrations never
introduce a second execution path.
"""
