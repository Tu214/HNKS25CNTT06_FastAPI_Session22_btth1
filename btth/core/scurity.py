from datetime import datetime, timezone, timedelta
import bcrypt
import jwt

SECRET_KEY = "c47990b7952adbb02e88a0e8d052a392de6b72d242fbcfb939f8f265b719488d"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

def hash_password(password: str) -> str:
    """Tạo salt ngẫu nhiên và hash mật khẩu bằng bcrypt."""
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
    return hashed.decode("utf-8")

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """So khớp mật khẩu người dùng nhập với chuỗi hash trong MySQL."""
    return bcrypt.checkpw(
        plain_password.encode("utf-8"),
        hashed_password.encode("utf-8")
    )

def create_access_token(username: str) -> str:
    """Cấp phát JWT chứa sub, iat, exp (hết hạn sau 30 phút)."""
    now = datetime.now(timezone.utc)
    expire = now + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    
    payload = {
        "sub": username,
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp())
    }
    
    return jwt.encode(
        payload,
        SECRET_KEY,
        algorithm=ALGORITHM,
        headers={"alg": ALGORITHM, "typ": "JWT"}
    )

def decode_access_token(token: str) -> dict | None:
    """Giải mã và xác thực token JWT."""
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except jwt.PyJWTError:
        return None