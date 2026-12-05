import os, zipfile

root = r"C:\Users\ASUS\OneDrive\Desktop"
out = os.path.join(root, "AgentShield_complete.zip")
include = ["backend", "frontend", "docker", "docs", "scripts", ".env", ".env.example", ".gitignore", "README.md", "AGENTSHIELD_PROMPT_1_TO_7_AUDIT.md", "AGENTSHIELD_FINAL_REPORT.docx"]
exclude_dirs = {"node_modules", ".venv", "__pycache__", ".ruff_cache", "pgdata", ".pytest_cache"}

with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
    for name in include:
        path = os.path.join(root, name)
        if not os.path.exists(path):
            continue
        if os.path.isfile(path):
            zf.write(path, name)
            continue
        for dirpath, dirnames, filenames in os.walk(path):
            # prune excluded dirs
            dirnames[:] = [d for d in dirnames if d not in exclude_dirs]
            for fn in filenames:
                full = os.path.join(dirpath, fn)
                arc = os.path.relpath(full, root)
                zf.write(full, arc)

print("created", out, os.path.getsize(out))
