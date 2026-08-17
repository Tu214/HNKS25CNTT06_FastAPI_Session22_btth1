from fastapi import FastAPI
from core.database import engine, Base
from routers import auth

Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="DevConnect Authentication System",
    description="Hệ thống xác thực an toàn với Bcrypt, JWT & MySQL"
)

app.include_router(auth.router)
