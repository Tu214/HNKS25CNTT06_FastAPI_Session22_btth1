from sqlalchemy.orm import Session
from models.user import User
from schemas.users import UserCreate
from core.scurity import hash_password, verify_password, create_access_token

def register_user(db: Session, user_data: UserCreate) -> User | None:
    """Kiểm tra tài khoản tồn tại và lưu thông tin người dùng kèm mật khẩu đã hash."""
    existing_user = db.query(User).filter(User.username == user_data.username).first()
    if existing_user:
        return None
    
    hashed_pwd = hash_password(user_data.password)
    new_user = User(username=user_data.username, hashed_password=hashed_pwd)
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return new_user

def authenticate_user(db: Session, user_data: UserCreate) -> str | None:
    """Xác thực người dùng và sinh JWT Token khi hợp lệ."""
    user = db.query(User).filter(User.username == user_data.username).first()
    if not user or not verify_password(user_data.password, user.hashed_password):
        return None
    
    return create_access_token(username=user.username)