#!/usr/bin/env python3
"""One-command customer setup: download 3 skills, link PC with one-time code, create Desktop launcher."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import socket
import sys

from install_pc import DEFAULT_SKILL_SOURCES, check_skills, download_skills, protect_path
from manage_workers import DEFAULT_CONFIG, DEFAULT_RELAY_URL, link_account
from manager_ui import install_launcher


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--code", required=True, help="One-time link code from https://mcp.techboxcorp.id.vn/dashboard")
    parser.add_argument("--name", default=None, help="Display name for this PC (default: hostname)")
    parser.add_argument("--relay-url", default=DEFAULT_RELAY_URL, help="Relay base URL")
    parser.add_argument("--workspace", type=Path, default=None, help="Default workspace folder for AI projects")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG, help="Target private worker config path")
    parser.add_argument("--skills-dir", type=Path, default=None, help="Directory for downloaded skill files")
    parser.add_argument("--repair-skills", action="store_true", help="Re-download all three skill files")
    parser.add_argument("--no-launcher", action="store_true", help="Skip creating Desktop launcher on Windows")
    args = parser.parse_args(argv)

    base_dir = Path.home() / ".techbox-relay"
    workspace = (args.workspace or (Path.home() / "AI-Workspaces")).expanduser().resolve()
    workspace.mkdir(parents=True, exist_ok=True)
    skills_dir = (args.skills_dir or (base_dir / "skills")).expanduser().resolve()
    state_dir = (base_dir / "worker-state").resolve()
    state_dir.mkdir(parents=True, exist_ok=True)

    print("1/3 Downloading Superpowers, Graphify and Ponytail skill files...")
    skill_files = download_skills(skills_dir, sources=DEFAULT_SKILL_SOURCES, repair=args.repair_skills)

    print("2/3 Linking this PC with Techbox Relay...")
    display_name = (args.name or "").strip() or socket.gethostname() or "My PC"
    linked = link_account(
        args.relay_url,
        args.code,
        display_name,
        args.config,
        allowed_roots=[str(workspace)],
        skill_files=skill_files,
        state_dir=str(state_dir),
    )
    if os.name == "nt":
        protect_path(Path(linked["config_path"]).parent)
        protect_path(Path(linked["config_path"]))
        protect_path(state_dir)

    print("3/3 Verifying local skill files...")
    config = json.loads(Path(linked["config_path"]).read_text(encoding="utf-8"))
    check_skills(config)

    launcher_path = None
    if os.name == "nt" and not args.no_launcher:
        desktop = Path.home() / "Desktop"
        if desktop.is_dir():
            launcher_path = str(install_launcher(desktop, Path(linked["config_path"])))

    print(json.dumps({
        "ok": True,
        "worker_id": linked["worker_id"],
        "display_name": linked["display_name"],
        "relay_url": linked["relay_url"],
        "config_path": linked["config_path"],
        "workspace": str(workspace),
        "launcher": launcher_path,
    }, ensure_ascii=False, indent=2))
    print("\nDone! Start Techbox Manager with: python -X utf8 manager_ui.py")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"SETUP_FAILED: {error}", file=sys.stderr)
        sys.exit(1)
