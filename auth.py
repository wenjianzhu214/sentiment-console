# -*- coding: utf-8 -*-
"""账号管理：账号保存在本地 JSON 文件，密码以 PBKDF2 加盐哈希存储。

设计约束：
    1. 只有管理员录入的账号才能登录，页面不提供任何注册入口；
    2. 账号文件不记录邮箱、手机号等个人信息，只有用户名、角色与创建时间；
    3. 密码只存哈希，删除账号即失效。
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
ACCOUNTS_FILE = APP_DIR / "data" / "accounts.json"

_ITERATIONS = 120_000
_ROLES = ("admin", "user")


def _hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt),
        _ITERATIONS,
    ).hex()


def _load() -> dict:
    if not ACCOUNTS_FILE.exists():
        return {"users": []}
    try:
        data = json.loads(ACCOUNTS_FILE.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {"users": []}
    data.setdefault("users", [])
    return data


def _save(data: dict) -> None:
    ACCOUNTS_FILE.parent.mkdir(parents=True, exist_ok=True)
    ACCOUNTS_FILE.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    try:  # 仅本人可读写（Windows 上该调用可能无效，忽略即可）
        os.chmod(ACCOUNTS_FILE, 0o600)
    except OSError:
        pass


def secret_users() -> dict[str, dict]:
    """从 Streamlit secrets 读取账号（部署到云端时使用）。

    支持两种写法：
        [users]
        alice = "密码"
        bob = { password = "密码", role = "admin" }
    """
    try:
        import streamlit as st

        raw = st.secrets.get("users", {})
    except Exception:  # noqa: BLE001
        return {}

    result: dict[str, dict] = {}
    for name, value in dict(raw).items():
        if isinstance(value, dict):
            password = str(value.get("password", ""))
            role = str(value.get("role", "user"))
        else:
            password, role = str(value), "user"
        if password:
            result[str(name)] = {"password": password, "role": role if role in _ROLES else "user"}
    return result


def list_users() -> list[dict]:
    """返回账号列表（不含密码哈希）。"""
    users = [
        {"username": u["username"], "role": u.get("role", "user"), "created": u.get("created", "")}
        for u in _load()["users"]
    ]
    known = {u["username"] for u in users}
    for name, info in secret_users().items():
        if name not in known:
            users.append({"username": name, "role": info["role"], "created": "部署配置"})
    return users


def verify(username: str, password: str) -> dict | None:
    """校验账号密码，成功时返回账号信息，失败返回 None。"""
    username = (username or "").strip()
    if not username or not password:
        return None
    for user in _load()["users"]:
        if user["username"] == username:
            expected = _hash_password(password, user["salt"])
            if secrets.compare_digest(expected, user["hash"]):
                return {"username": username, "role": user.get("role", "user")}
            return None
    cloud = secret_users().get(username)
    if cloud and secrets.compare_digest(cloud["password"], password):
        return {"username": username, "role": cloud["role"]}
    return None


def add_user(username: str, password: str, role: str = "user") -> str:
    """新增账号；返回空字符串表示成功，否则返回错误提示。"""
    username = (username or "").strip()
    if not (2 <= len(username) <= 20):
        return "用户名长度需在 2～20 个字符之间"
    if len(password or "") < 6:
        return "密码至少 6 位"
    if role not in _ROLES:
        return "角色只能是 admin 或 user"

    data = _load()
    if any(u["username"] == username for u in data["users"]):
        return "该用户名已存在"

    salt = secrets.token_hex(16)
    data["users"].append(
        {
            "username": username,
            "salt": salt,
            "hash": _hash_password(password, salt),
            "role": role,
            "created": time.strftime("%Y-%m-%d %H:%M"),
        }
    )
    _save(data)
    return ""


def delete_user(username: str) -> str:
    """删除账号；管理员账号不允许删除，避免无人可管理。"""
    data = _load()
    target = next((u for u in data["users"] if u["username"] == username), None)
    if target is None:
        return "账号不存在"
    if target.get("role") == "admin":
        return "管理员账号不能删除"
    data["users"] = [u for u in data["users"] if u["username"] != username]
    _save(data)
    return ""


def change_password(username: str, password: str) -> str:
    """重置指定账号的密码。"""
    if len(password or "") < 6:
        return "密码至少 6 位"
    data = _load()
    target = next((u for u in data["users"] if u["username"] == username), None)
    if target is None:
        return "账号不存在"
    salt = secrets.token_hex(16)
    target["salt"] = salt
    target["hash"] = _hash_password(password, salt)
    _save(data)
    return ""


def ensure_admin(username: str = "admin", password: str = "123456") -> None:
    """首次运行时写入默认管理员账号（已存在任何账号则跳过）。"""
    data = _load()
    if data["users"]:
        return
    salt = secrets.token_hex(16)
    data["users"].append(
        {
            "username": username,
            "salt": salt,
            "hash": _hash_password(password, salt),
            "role": "admin",
            "created": time.strftime("%Y-%m-%d %H:%M"),
        }
    )
    _save(data)


if __name__ == "__main__":
    import sys

    args = sys.argv[1:]
    if not args or args[0] == "list":
        ensure_admin()
        for item in list_users():
            print(item)
    elif args[0] == "add" and len(args) >= 3:
        print(add_user(args[1], args[2], args[3] if len(args) > 3 else "user") or "已添加")
    elif args[0] == "passwd" and len(args) >= 3:
        print(change_password(args[1], args[2]) or "密码已更新")
    elif args[0] == "del" and len(args) >= 2:
        print(delete_user(args[1]) or "已删除")
    else:
        print("用法：python auth.py [list | add 用户名 密码 [角色] | passwd 用户名 新密码 | del 用户名]")
