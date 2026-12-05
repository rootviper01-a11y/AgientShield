"""AgentShield GitHub integration.

A GitHub App (installation-level permissions) exposed as gateway tools. Every
operation is authorized by the central gateway and resource-bound by the adapter
before any GitHub API call. Credentials are encrypted at rest; retrieved GitHub
content is treated as untrusted data.
"""
