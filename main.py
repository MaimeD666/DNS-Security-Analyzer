"""Приложение стенда. Один процесс Uvicorn обслуживает один сеанс."""

from backend.api import create_app
from backend.controller import SessionController

app = create_app(SessionController())
