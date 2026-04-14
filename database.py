from typing import Dict, Set
from models import UserInDB

fake_users_db: Dict[str, UserInDB] = {}
token_blacklist: Set[str] = set()
