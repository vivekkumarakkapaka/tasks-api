"""Tasks API: register, log in, manage your own tasks.

Install:  pip install fastapi uvicorn pyjwt python-multipart
Set key:  export SECRET_KEY="a long random string, 32+ characters"
          (Windows PowerShell: $env:SECRET_KEY="...")
Run:      uvicorn main:app --reload
Try it:   http://127.0.0.1:8000/docs
"""
import hashlib
import hmac
import os
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, FastAPI, HTTPException, Path, Query
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel, ConfigDict, Field

SECRET_KEY = os.environ["SECRET_KEY"]
DB = os.getenv("DB_PATH", "tasks.db")
if len(SECRET_KEY) < 32:
    raise RuntimeError("SECRET_KEY must be at least 32 characters")

app = FastAPI(title="Tasks API")
oauth2 = OAuth2PasswordBearer(tokenUrl="login")


def query(sql, args=()):
    """Run one SQL statement and return (rows, affected_count)."""
    with closing(sqlite3.connect(DB)) as con, con:
        cur = con.execute(sql, args)
        return cur.fetchall(), cur.rowcount


query("""CREATE TABLE IF NOT EXISTS users(
    username TEXT PRIMARY KEY, salt BLOB, password BLOB)""")
query("""CREATE TABLE IF NOT EXISTS tasks(
    id INTEGER PRIMARY KEY, owner TEXT, title TEXT, done INTEGER)""")
query("CREATE INDEX IF NOT EXISTS idx_tasks_owner ON tasks(owner)")


class User(BaseModel):
    username: str = Field(min_length=3, max_length=30)
    password: str = Field(min_length=8, max_length=100)


class Task(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    title: str = Field(min_length=1, max_length=200)
    done: bool = False


def hash_password(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)


DUMMY_SALT = secrets.token_bytes(16)
TaskId = Path(ge=1, le=2**63 - 1)  # larger numbers would crash SQLite


def current_user(token: str = Depends(oauth2)):
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=["HS256"])["sub"]
    except (jwt.InvalidTokenError, KeyError):
        raise HTTPException(401, "Invalid or expired token")


@app.post("/register", status_code=201)
def register(user: User):
    salt = secrets.token_bytes(16)
    try:
        query("INSERT INTO users VALUES (?,?,?)",
              (user.username, salt, hash_password(user.password, salt)))
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Username already taken")
    return {"username": user.username}


@app.post("/login")
def login(form: OAuth2PasswordRequestForm = Depends()):
    rows, _ = query("SELECT salt, password FROM users WHERE username=?",
                    (form.username,))
    # Hash even for unknown users, so response time does not reveal them.
    salt, stored = rows[0] if rows else (DUMMY_SALT, b"")
    if not hmac.compare_digest(stored, hash_password(form.password, salt)):
        raise HTTPException(401, "Wrong username or password")
    expires = datetime.now(timezone.utc) + timedelta(hours=1)
    token = jwt.encode({"sub": form.username, "exp": expires},
                       SECRET_KEY, algorithm="HS256")
    return {"access_token": token, "token_type": "bearer"}


@app.get("/tasks")
def list_tasks(user: str = Depends(current_user),
               limit: int = Query(50, ge=1, le=100),
               offset: int = Query(0, ge=0, le=1_000_000)):
    rows, _ = query(
        "SELECT id, title, done FROM tasks WHERE owner=? "
        "ORDER BY id LIMIT ? OFFSET ?", (user, limit, offset))
    return [{"id": i, "title": t, "done": bool(d)} for i, t, d in rows]


@app.post("/tasks", status_code=201)
def create_task(task: Task, user: str = Depends(current_user)):
    rows, _ = query(
        "INSERT INTO tasks(owner, title, done) VALUES (?,?,?) RETURNING id",
        (user, task.title, task.done))
    return {"id": rows[0][0], **task.model_dump()}


@app.put("/tasks/{task_id}")
def update_task(task: Task, task_id: int = TaskId, user: str = Depends(current_user)):
    _, count = query("UPDATE tasks SET title=?, done=? WHERE id=? AND owner=?",
                     (task.title, task.done, task_id, user))
    if not count:
        raise HTTPException(404, "Task not found")
    return {"id": task_id, **task.model_dump()}


@app.delete("/tasks/{task_id}", status_code=204)
def delete_task(task_id: int = TaskId, user: str = Depends(current_user)):
    _, count = query("DELETE FROM tasks WHERE id=? AND owner=?", (task_id, user))
    if not count:
        raise HTTPException(404, "Task not found")
