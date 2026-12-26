# Tasks API

A small REST API built with FastAPI and SQLite. Users register, log in with a token, and manage their own tasks.

## Run it

    pip install -r requirements.txt
    export SECRET_KEY="a long random string, at least 32 characters"
    uvicorn main:app --reload

On Windows PowerShell, use `$env:SECRET_KEY="..."` instead of `export`.

Then open http://127.0.0.1:8000/docs
