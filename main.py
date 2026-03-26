import uuid
import time
from fastapi import FastAPI, HTTPException, status, Request, Response, Header
from pydantic import BaseModel, EmailStr, Field, field_validator
from typing import Optional, List, Annotated
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
import secrets
from datetime import datetime
import re

app = FastAPI()

# Секретный ключ для подписи
SECRET_KEY = secrets.token_urlsafe(32)
serializer = URLSafeTimedSerializer(SECRET_KEY)

sample_products = [
    {"product_id": 123, "name": "Smartphone", "category": "Electronics", "price": 599.99},
    {"product_id": 456, "name": "Phone Case", "category": "Accessories", "price": 19.99},
    {"product_id": 789, "name": "Iphone", "category": "Electronics", "price": 1299.99},
    {"product_id": 101, "name": "Headphones", "category": "Accessories", "price": 99.99},
    {"product_id": 202, "name": "Smartwatch", "category": "Electronics", "price": 299.99},
]


class UserCreate(BaseModel):
    name: str
    email: EmailStr
    age: Optional[int] = Field(None, gt=0)
    is_subscribed: bool = False

class LoginRequest(BaseModel):
    username: str
    password: str


# База данных пользователей
users_db = {}

# Тестовый пользователь
TEST_USER = {
    "user_id": str(uuid.uuid4()),
    "username": "user123",
    "password": "password123",
    "name": "Test User",
    "email": "test@example.com",
    "age": 25,
    "is_subscribed": True
}

users_db[TEST_USER["user_id"]] = TEST_USER



class CommonHeaders(BaseModel):
    user_agent: Annotated[str, Field(alias="User-Agent")]
    accept_language: Annotated[str, Field(alias="Accept-Language")]

    @field_validator("accept_language")
    @classmethod
    def validate_accept_language(cls, v: str) -> str:
        # Простая регулярка для проверки формата (язык-регион или язык)
        pattern = r"^[a-zA-Z\-]+(,[a-zA-Z\-]+(;q=\d\.\d)?)*$"
        if not re.match(pattern, v):
            raise ValueError('Неверный формат заголовка Accept-Language')
        return v

# 2. Реализуем маршруты

@app.get("/header")
async def get_header(header: Annotated[CommonHeaders, Header()]):
    """Возвращает извлеченные заголовки."""
    return {
        "User-Agent": header.user_agent,
        "Accept-Language": header.accept_language
    }

@app.get("/info")
async def get_info(headers: Annotated[CommonHeaders, Header()], response: Response):
    """Возвращает заголовки, приветствие и добавляет кастомный заголовок в ответ."""
    
    # Добавляем кастомный HTTP-заголовок с текущим временем
    current_time = datetime.now().isoformat(timespec='seconds')
    response.headers["X-Server-Time"] = current_time
    
    return {
        "message": "Добро пожаловать! Ваши заголовки успешно обработаны.",
        "headers": {
            "User-Agent": headers.user_agent,
            "Accept-Language": headers.accept_language
        }
    }


def create_session_token(user_id: str, timestamp: int) -> str:
    """
    Создает подписанный токен сессии в формате: user_id.timestamp.signature
    """
    # Формируем строку для подписи
    data = f"{user_id}.{timestamp}"
    # Подписываем данные
    signature = serializer.dumps(data)
    return signature


def verify_session_token(token: str) -> tuple[Optional[str], Optional[int]]:
    """
    Проверяет токен и возвращает (user_id, timestamp) или (None, None) при ошибке
    """
    try:
        # Расшифровываем подпись
        data = serializer.loads(token)
        # Разделяем данные
        parts = data.split('.')
        if len(parts) != 2:
            return None, None

        user_id = parts[0]
        timestamp = int(parts[1])

        # Проверяем формат UUID
        try:
            uuid.UUID(user_id)
        except ValueError:
            return None, None

        return user_id, timestamp

    except (BadSignature, SignatureExpired, ValueError, IndexError):
        return None, None


def should_update_session(last_activity: int) -> tuple[bool, bool]:
    """
    Определяет, нужно ли обновлять сессию и активна ли она
    Возвращает (is_active, should_update)
    """
    current_time = int(time.time())
    elapsed = current_time - last_activity

    # Сессия истекла (больше 5 минут)
    if elapsed > 300:  # 5 минут = 300 секунд
        return False, False

    # Нужно обновить, если прошло 3-5 минут
    should_update = elapsed >= 180  # 3 минуты = 180 секунд

    return True, should_update



@app.get("/headers")
async def get_headers(
        user_agent: Optional[str] = Header(None, alias="User-Agent"),
        accept_language: Optional[str] = Header(None, alias="Accept-Language")):
            if user_agent is None or accept_language is None:
                raise HTTPException(
                    status_code=400,
                    detail="Missing required headers: User-Agent or Accept-Language"
                )
            language_pattern = r"^[a-zA-Z\-]+(,[a-zA-Z\-]+(;q=\d\.\d)?)*$"
            if not re.match(language_pattern, accept_language):
                raise HTTPException(
                    status_code=400,
                    detail="Invalid Accept-Language format"
                )
            return{
                "User-Agent": user_agent,
                "Accept-Language": accept_language
            }

@app.post("/login")
async def login(response: Response, login_data: LoginRequest):
    username = login_data.username
    password = login_data.password

    # Проверка учетных данных
    user = None
    for user_data in users_db.values():
        if user_data["username"] == username and user_data["password"] == password:
            user = user_data
            break

    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Неверные учетные данные"
        )

    user_id = user["user_id"]
    current_timestamp = int(time.time())

    # Создаем подписанный токен
    session_token = create_session_token(user_id, current_timestamp)

    # Устанавливаем cookie
    response.set_cookie(
        key="session_token",
        value=session_token,
        httponly=True,
        max_age=300,  # 5 минут
        samesite="lax"
    )

    return {
        "message": "Успешный вход",
        "user_id": user_id,
        "session_expires_at": current_timestamp + 300
    }




@app.get("/profile")
async def get_profile(request: Request, response: Response):
    session_token = request.cookies.get("session_token")

    if not session_token:
        response.status_code = status.HTTP_401_UNAUTHORIZED
        return {"message": "Session expired"}

    # Проверяем токен
    user_id, timestamp = verify_session_token(session_token)

    if not user_id or not timestamp:
        response.status_code = status.HTTP_401_UNAUTHORIZED
        return {"message": "Invalid session"}

    # Проверяем, активна ли сессия и нужно ли обновить
    is_active, should_update = should_update_session(timestamp)

    if not is_active:
        response.status_code = status.HTTP_401_UNAUTHORIZED
        return {"message": "Session expired"}

    # Получаем данные пользователя
    if user_id not in users_db:
        response.status_code = status.HTTP_401_UNAUTHORIZED
        return {"message": "Invalid session"}

    user_data = users_db[user_id]

    # Обновляем сессию если нужно
    if should_update:
        current_timestamp = int(time.time())
        new_token = create_session_token(user_id, current_timestamp)
        response.set_cookie(
            key="session_token",
            value=new_token,
            httponly=True,
            max_age=300,
            samesite="lax"
        )

    # Возвращаем профиль
    return {
        "profile": {
            "user_id": user_data["user_id"],
            "username": user_data["username"],
            "name": user_data["name"],
            "email": user_data["email"],
            "age": user_data.get("age"),
            "is_subscribed": user_data.get("is_subscribed", False)
        },
        "session_info": {
            "last_activity": timestamp,
            "current_time": int(time.time()),
            "session_renewed": should_update
        }
    }


@app.get("/session-info")
async def get_session_info(request: Request):
    """
    Вспомогательный эндпоинт для отладки сессии
    """
    session_token = request.cookies.get("session_token")

    if not session_token:
        return {"message": "No session token found"}

    user_id, timestamp = verify_session_token(session_token)

    if not user_id or not timestamp:
        return {"message": "Invalid session token"}

    current_time = int(time.time())
    elapsed = current_time - timestamp

    return {
        "session_exists": True,
        "user_id": user_id,
        "last_activity": timestamp,
        "last_activity_readable": time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(timestamp)),
        "current_time": current_time,
        "current_time_readable": time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(current_time)),
        "elapsed_seconds": elapsed,
        "elapsed_minutes": round(elapsed / 60, 2),
        "is_active": elapsed <= 300,
        "should_update": elapsed >= 180,
        "expires_in": max(0, 300 - elapsed)
    }


@app.post("/logout")
async def logout(response: Response):
    response.delete_cookie("session_token")
    return {"message": "Выход выполнен"}


@app.post("/create_user")
async def create_user(user: UserCreate):
    user_id = str(uuid.uuid4())

    user_data = {
        "user_id": user_id,
        "username": f"user_{user_id[:8]}",
        "password": "default_password",  # В реальном приложении хэшировать!
        **user.model_dump()
    }

    users_db[user_id] = user_data

    return {
        "user_id": user_id,
        "name": user.name,
        "email": user.email,
        "age": user.age,
        "is_subscribed": user.is_subscribed
    }


@app.get("/user")
async def get_user(request: Request, response: Response):
    # Оставляем для обратной совместимости, но используем ту же логику
    session_token = request.cookies.get("session_token")

    if not session_token:
        response.status_code = status.HTTP_401_UNAUTHORIZED
        return {"message": "Session expired"}

    user_id, timestamp = verify_session_token(session_token)

    if not user_id or not timestamp:
        response.status_code = status.HTTP_401_UNAUTHORIZED
        return {"message": "Invalid session"}

    is_active, should_update = should_update_session(timestamp)

    if not is_active:
        response.status_code = status.HTTP_401_UNAUTHORIZED
        return {"message": "Session expired"}

    if user_id not in users_db:
        response.status_code = status.HTTP_401_UNAUTHORIZED
        return {"message": "Invalid session"}

    if should_update:
        current_timestamp = int(time.time())
        new_token = create_session_token(user_id, current_timestamp)
        response.set_cookie(
            key="session_token",
            value=new_token,
            httponly=True,
            max_age=300,
            samesite="lax"
        )

    user_data = users_db[user_id]
    return {"profile": {
        "user_id": user_data["user_id"],
        "username": user_data["username"],
        "name": user_data["name"],
        "email": user_data["email"]
    }}


@app.get("/products/search")
async def search_products(
        keyword: str,
        category: Optional[str] = None,
        limit: int = 10
):
    results = []
    for product in sample_products:
        if keyword.lower() in product["name"].lower():
            if category is None or product["category"] == category:
                results.append(product)
    return results[:limit]


@app.get("/product/{product_id}")
async def get_product(product_id: int):
    for product in sample_products:
        if product["product_id"] == product_id:
            return product
    raise HTTPException(status_code=404, detail="Product not found")