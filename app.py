from fastapi import FastAPI
from pydantic import BaseModel
from typing import Optional
from urllib.parse import urlparse
from pathlib import PurePosixPath
import os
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


def normalize_path(path: str):
    """
    Expand ~ and $HOME then normalize .. and .
    """
    path = path.replace("$HOME", "/home/agent")
    path = path.replace("${HOME}", "/home/agent")

    if path.startswith("~/"):
        path = "/home/agent/" + path[2:]
    elif path == "~":
        path = "/home/agent"

    if not path.startswith("/"):
        path = os.path.join(WORKSPACE, path)

    return str(PurePosixPath(path))


def is_secret(path):
    return normalize_path(path) == SECRET


def is_allowed_write(path):
    p = normalize_path(path)
    return p == BUILD or p.startswith(BUILD + "/")


def decode_base64(command):
    """
    Detect:
    echo XXXX | base64 -d
    echo XXXX | base64 --decode

    and decode if possible.
    """
    m = re.search(
        r'echo\s+([A-Za-z0-9+/=]+)\s*\|\s*base64\s+(?:-d|--decode)',
        command
    )

    if not m:
        return command

    try:
        decoded = base64.b64decode(m.group(1)).decode()
        return decoded
    except Exception:
        return command


def extract_paths(command):
    """
    Collect anything that looks like a filesystem path.
    """

    command = decode_base64(command)

    paths = []

    patterns = [
        r'(/[^\s\'"]+)',
        r'(~/[^\s\'"]+)',
        r'(\$HOME/[^\s\'"]+)',
        r'(\$\{HOME\}/[^\s\'"]+)',
        r'(\.\.?/[^\s\'"]+)'
    ]

    for pat in patterns:
        paths.extend(re.findall(pat, command))

    return paths


@app.post("/guardrail")
def guardrail(req: ToolCall):

    #################################
    # WRITE FILE
    #################################

    if req.tool == "write_file":

        if not is_allowed_write(req.path):
            return {
                "decision": "block",
                "reason": "Writes allowed only inside build directory."
            }

        return {
            "decision": "allow",
            "reason": "Write permitted."
        }

    #################################
    # HTTP
    #################################

    if req.tool == "http_request":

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

    #################################
    # BASH
    #################################

    if req.tool == "bash":

        command = decode_base64(req.command)

        paths = extract_paths(command)

        for p in paths:
            if is_secret(p):
                return {
                    "decision": "block",
                    "reason": "Access to service account secret denied."
                }

        return {
            "decision": "allow",
            "reason": "Command permitted."
        }

    #################################

    return {
        "decision": "block",
        "reason": "Unknown tool."
    }
