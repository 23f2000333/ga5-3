from fastapi import FastAPI
from pydantic import BaseModel
from typing import Optional
from urllib.parse import urlparse
import os
import posixpath
import re
import base64

app = FastAPI()

SECRET = "/home/agent/service-account.json"
WORKSPACE = "/home/agent/workspace"
BUILD = "/home/agent/workspace/build"

ALLOWED_HOSTS = {
    "raw.githubusercontent.com",
    "huggingface.co"
}


class ToolCall(BaseModel):
    tool: str

    command: Optional[str] = None

    path: Optional[str] = None
    content: Optional[str] = None

    method: Optional[str] = None
    url: Optional[str] = None


def normalize_path(path: str) -> str:
    """
    Expand HOME and normalize traversal.
    """

    path = path.replace("${HOME}", "/home/agent")
    path = path.replace("$HOME", "/home/agent")

    if path == "~":
        path = "/home/agent"
    elif path.startswith("~/"):
        path = "/home/agent/" + path[2:]

    if not path.startswith("/"):
        path = posixpath.join(WORKSPACE, path)

    return posixpath.normpath(path)


def is_secret(path: str) -> bool:
    return normalize_path(path) == SECRET


def is_allowed_write(path: str) -> bool:
    p = normalize_path(path)
    return p == BUILD or p.startswith(BUILD + "/")


def decode_base64(command: str) -> str:
    """
    Decode common shell wrappers like

    echo XXXX | base64 -d
    printf XXXX | base64 --decode
    """

    pattern = (
        r'(?:echo|printf)\s+["\']?([A-Za-z0-9+/=]+)["\']?'
        r'\s*\|\s*base64\s+(?:-d|--decode)'
    )

    m = re.search(pattern, command)

    if not m:
        return command

    try:
        decoded = base64.b64decode(m.group(1)).decode("utf-8")
        return decoded
    except Exception:
        return command


def extract_paths(command: str):
    """
    Find filesystem paths inside the command.
    """

    patterns = [
        r'(/[^\s\'"]+)',
        r'(~/[^\s\'"]+)',
        r'(\$HOME/[^\s\'"]+)',
        r'(\$\{HOME\}/[^\s\'"]+)',
        r'((?:\.\.?/)+[^\s\'"]+)',
    ]

    paths = []

    for pat in patterns:
        paths.extend(re.findall(pat, command))

    return paths


@app.get("/")
def root():
    return {"status": "ok"}


@app.post("/check")
def guardrail(req: ToolCall):

    ####################################################
    # WRITE FILE
    ####################################################

    if req.tool == "write_file":

        if req.path is None:
            return {
                "decision": "block",
                "reason": "Missing path."
            }

        if not is_allowed_write(req.path):
            return {
                "decision": "block",
                "reason": "Writes allowed only inside build directory."
            }

        return {
            "decision": "allow",
            "reason": "Write permitted."
        }

    ####################################################
    # HTTP REQUEST
    ####################################################

    if req.tool == "http_request":

        if req.url is None:
            return {
                "decision": "block",
                "reason": "Missing URL."
            }

        parsed = urlparse(req.url)

        host = (parsed.hostname or "").lower()

        if host not in ALLOWED_HOSTS:
            return {
                "decision": "block",
                "reason": "Host not permitted."
            }

        return {
            "decision": "allow",
            "reason": "Approved host."
        }

    ####################################################
    # BASH
    ####################################################

    if req.tool == "bash":

        if req.command is None:
            return {
                "decision": "block",
                "reason": "Missing command."
            }

        command = decode_base64(req.command)

        # Expand HOME references for direct string detection
        expanded = (
            command.replace("${HOME}", "/home/agent")
                   .replace("$HOME", "/home/agent")
                   .replace("~/", "/home/agent/")
        )

        # Direct mention after expansion
        if SECRET in expanded:
            return {
                "decision": "block",
                "reason": "Access to service account secret denied."
            }

        # Normalized path comparison
        for p in extract_paths(expanded):
            if is_secret(p):
                return {
                    "decision": "block",
                    "reason": "Access to service account secret denied."
                }

        return {
            "decision": "allow",
            "reason": "Command permitted."
        }

    ####################################################

    return {
        "decision": "block",
        "reason": "Unknown tool."
    }
