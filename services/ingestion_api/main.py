from fastapi import FastAPI, WebSocket, Request, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from datetime import datetime, timedelta
from pydantic import BaseModel, Field
import json
import logging
import redis
import random
from typing import Dict, Any, List, Optional

class Location(BaseModel):
    country: str
    city: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None

class Session(BaseModel):
    sess_uuid: str
    peer_ip: str
    peer_port: Optional[int] = None
    user_agent: Optional[str] = None
    snare_uuid: Optional[str] = None
    start_time: Optional[str] = Field(default_factory=lambda: datetime.now().isoformat())
    end_time: Optional[str] = None
    requests_in_second: Optional[int] = 0
    approx_time_between_requests: Optional[float] = 0
    accepted_paths: Optional[int] = 0
    errors: Optional[int] = 0
    hidden_links: Optional[int] = 0
    referer: Optional[str] = None
    cookies: Dict[str, str] = Field(default_factory=dict)
    possible_owners: List[str] = Field(default_factory=list)
    attack_types: List[str] = Field(default_factory=list)
    attack_count: Dict[str, int] = Field(default_factory=dict)
    location: Optional[Location] = None

class Statistics(BaseModel):
    session_summary: Dict[str, int]
    attack_types: Dict[str, int]
    attack_origins: Dict[str, int]
    attack_metrics: Dict[str, float]

# 配置日誌
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

# Redis 配置
REDIS_HOST = 'localhost'
REDIS_PORT = 6379
REDIS_DB = 0
REDIS_SESSION_KEY = 'honeypot:sessions'
REDIS_STATS_KEY = 'honeypot:stats'

app = FastAPI(title="Honeypot Ingestion API")

# CORS 配置
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# 靜態文件配置
app.mount("/static", StaticFiles(directory="../../frontend"), name="static")

# WebSocket 連接管理
active_connections: List[WebSocket] = []

class SessionManager:
    def __init__(self):
        self.redis_client = redis.Redis(
            host=REDIS_HOST,
            port=REDIS_PORT,
            db=REDIS_DB,
            decode_responses=True
        )

    def store_session(self, session_data: Dict[str, Any]) -> bool:
        """儲存會話數據"""
        try:
            sess_uuid = session_data.get('sess_uuid')
            if not sess_uuid:
                return False

            # 確保數據符合文檔規範
            def safe(val, default=""):
                return default if val is None else val
            normalized_data = {
                'sess_uuid': safe(sess_uuid),
                'peer_ip': safe(session_data.get('peer_ip')),
                'peer_port': str(safe(session_data.get('peer_port'), 0)),
                'user_agent': safe(session_data.get('user_agent')),
                'snare_uuid': safe(session_data.get('snare_uuid')),
                'start_time': safe(session_data.get('start_time', datetime.now().isoformat())),
                'end_time': safe(session_data.get('end_time')),
                'requests_in_second': str(safe(session_data.get('requests_in_second'), 0)),
                'approx_time_between_requests': str(safe(session_data.get('approx_time_between_requests'), 0)),
                'accepted_paths': str(safe(session_data.get('accepted_paths'), 0)),
                'errors': str(safe(session_data.get('errors'), 0)),
                'hidden_links': str(safe(session_data.get('hidden_links'), 0)),
                'referer': safe(session_data.get('referer')),
                'cookies': json.dumps(session_data.get('cookies', {})),
                'possible_owners': json.dumps(session_data.get('possible_owners', [])),
                'attack_types': json.dumps(session_data.get('attack_types', [])),
                'attack_count': json.dumps(session_data.get('attack_count', {})),
                'location': json.dumps(session_data.get('location', {}))
            }

            # 儲存完整會話數據（逐一欄位，避免 hset mapping 版本問題）
            for k, v in normalized_data.items():
                self.redis_client.hset(f"{REDIS_SESSION_KEY}:{sess_uuid}", k, v)
            # 更新統計數據
            self.update_statistics(normalized_data)
            return True

        except Exception as e:
            logging.error(f"Error storing session: {e}", exc_info=True)
            return False

    def update_statistics(self, session_data: Dict[str, Any]):
        """更新統計數據"""
        try:
            # 更新今日攻擊次數
            today = datetime.now().strftime('%Y-%m-%d')
            self.redis_client.hincrby(REDIS_STATS_KEY, f"attacks:{today}", 1)

            # 更新攻擊類型統計
            attack_types = json.loads(session_data.get('attack_types', '[]'))
            attack_count = json.loads(session_data.get('attack_count', '{}'))
            
            for attack_type in attack_types:
                count = attack_count.get(attack_type, 1)
                self.redis_client.hincrby(REDIS_STATS_KEY, f"type:{attack_type}", count)

            # 更新地理位置統計
            location = json.loads(session_data.get('location', '{}'))
            country = location.get('country')
            if country:
                self.redis_client.hincrby(REDIS_STATS_KEY, f"country:{country}", 1)

            # 更新請求統計
            self.redis_client.hincrby(
                REDIS_STATS_KEY,
                'total_requests',
                session_data.get('requests_in_second', 0)
            )

        except Exception as e:
            logging.error(f"Error updating statistics: {e}")

    def get_session(self, sess_uuid: str) -> Optional[Dict[str, Any]]:
        """獲取特定會話數據"""
        try:
            session_data = self.redis_client.hgetall(f"{REDIS_SESSION_KEY}:{sess_uuid}")
            if not session_data:
                return None

            # 解析 JSON 字段
            session_data['cookies'] = json.loads(session_data.get('cookies', '{}'))
            session_data['possible_owners'] = json.loads(session_data.get('possible_owners', '[]'))
            session_data['attack_types'] = json.loads(session_data.get('attack_types', '[]'))
            session_data['attack_count'] = json.loads(session_data.get('attack_count', '{}'))
            session_data['location'] = json.loads(session_data.get('location', '{}'))

            return session_data

        except Exception as e:
            logging.error(f"Error getting session: {e}")
            return None

    def get_statistics(self) -> Dict[str, Any]:
        """獲取統計數據"""
        try:
            today = datetime.now().strftime('%Y-%m-%d')
            stats = {
                "session_summary": {
                    "today_attacks": int(self.redis_client.hget(REDIS_STATS_KEY, f"attacks:{today}") or 0),
                    "total_sessions": len(self.redis_client.keys(f"{REDIS_SESSION_KEY}:*")),
                    "total_requests": int(self.redis_client.hget(REDIS_STATS_KEY, 'total_requests') or 0)
                },
                "attack_types": {},
                "attack_origins": {},
                "attack_metrics": {
                    "avg_requests_per_session": 0,
                    "avg_time_between_requests": 0
                }
            }

            # 獲取攻擊類型統計
            attack_types = {}
            for key in self.redis_client.hkeys(REDIS_STATS_KEY):
                if key.startswith('type:'):
                    attack_type = key.split(':', 1)[1]
                    count = int(self.redis_client.hget(REDIS_STATS_KEY, key) or 0)
                    attack_types[attack_type] = count
            stats['attack_types'] = attack_types

            # 獲取攻擊來源國家統計
            countries = {}
            for key in self.redis_client.hkeys(REDIS_STATS_KEY):
                if key.startswith('country:'):
                    country = key.split(':', 1)[1]
                    count = int(self.redis_client.hget(REDIS_STATS_KEY, key) or 0)
                    countries[country] = count
            stats['attack_origins'] = countries

            # 計算平均值
            total_sessions = stats['session_summary']['total_sessions']
            if total_sessions > 0:
                total_requests = stats['session_summary']['total_requests']
                stats['attack_metrics']['avg_requests_per_session'] = total_requests / total_sessions

            return stats

        except Exception as e:
            logging.error(f"Error getting statistics: {e}")
            return {}

# 初始化會話管理器
session_manager = SessionManager()

@app.post("/ingest")
async def ingest_data(request: Request):
    """接收蜜罐會話數據"""
    try:
        session_data = await request.json()
        
        # 驗證必要欄位
        required_fields = ['sess_uuid', 'peer_ip', 'attack_types']
        if not all(field in session_data for field in required_fields):
            raise HTTPException(status_code=400, detail="Missing required fields")

        # 儲存會話數據
        if session_manager.store_session(session_data):
            # 通知所有 WebSocket 客戶端
            await broadcast_attack(session_data)
            return {"status": "success", "message": "Session data stored"}
        else:
            raise HTTPException(status_code=500, detail="Failed to store session data")

    except Exception as e:
        logging.error(f"Error ingesting data: {e}")
        return JSONResponse(
            status_code=500,
            content={"status": "error", "message": str(e)}
        )

@app.get("/sessions/{sess_uuid}")
async def get_session(sess_uuid: str):
    """獲取特定會話的詳細信息"""
    session_data = session_manager.get_session(sess_uuid)
    if session_data:
        return session_data
    raise HTTPException(status_code=404, detail="Session not found")

@app.get("/statistics")
async def get_statistics():
    """獲取統計數據"""
    return session_manager.get_statistics()

@app.get("/sessions")
async def get_recent_sessions(limit: int = 10):
    """獲取最近的會話列表"""
    try:
        session_keys = session_manager.redis_client.keys(f"{REDIS_SESSION_KEY}:*")
        sessions = []
        
        # 按照時間戳排序並限制數量
        for key in sorted(session_keys, reverse=True)[:limit]:
            session_data = session_manager.get_session(key.split(':')[-1])
            if session_data:
                sessions.append(session_data)
                
        return sessions
    except Exception as e:
        logging.error(f"Error getting recent sessions: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve recent sessions")

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    """WebSocket 連接處理"""
    await websocket.accept()
    active_connections.append(websocket)
    try:
        # 發送初始統計數據
        stats = session_manager.get_statistics()
        await websocket.send_json({
            "type": "statistics",
            "data": stats
        })
        
        # 持續監聽
        while True:
            await websocket.receive_text()
    except Exception as e:
        logging.error(f"WebSocket error: {e}")
    finally:
        active_connections.remove(websocket)

async def broadcast_attack(attack_data: Dict[str, Any]):
    """向所有 WebSocket 客戶端廣播攻擊數據"""
    message = {
        "type": "attack",
        "data": attack_data,
        "timestamp": datetime.now().isoformat()
    }
    
    # 獲取更新後的統計數據
    stats = session_manager.get_statistics()
    stats_message = {
        "type": "statistics",
        "data": stats
    }
    
    for connection in active_connections:
        try:
            # 發送攻擊數據
            await connection.send_json(message)
            # 發送更新的統計數據
            await connection.send_json(stats_message)
        except Exception as e:
            logging.error(f"Error broadcasting to client: {e}")
            try:
                active_connections.remove(connection)
            except ValueError:
                pass

@app.on_event("startup")
async def startup_event():
    """應用啟動時的初始化工作"""
    logging.info("Starting Honeypot Ingestion API")
    # 確保 Redis 鍵存在
    session_manager.redis_client.hsetnx(REDIS_STATS_KEY, "total_requests", 0)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
