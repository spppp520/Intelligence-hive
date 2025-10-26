import logging
import json
import redis
from typing import Callable, Dict, Any

# Redis 配置
REDIS_HOST = 'localhost'
REDIS_PORT = 6379
REDIS_DB = 0
QUEUE_KEY = 'honeypot_data_queue'

def process_honeypot_data(processor: Callable[[Dict[str, Any]], Dict[str, Any]]) -> None:
    """從 Redis 隊列處理蜜罐數據"""
    try:
        # 連接到 Redis
        redis_client = redis.Redis(
            host=REDIS_HOST,
            port=REDIS_PORT,
            db=REDIS_DB,
            decode_responses=True
        )
        logging.info("Connected to Redis successfully")

        # 從隊列中獲取數據
        data = redis_client.lpop(QUEUE_KEY)
        if not data:
            logging.info("No data available in queue")
            return

        try:
            # 解析數據
            honeypot_data = json.loads(data)
            
            # 處理數據
            result = processor(honeypot_data)
            
            # 存儲處理結果
            store_processing_result(result)
            
            logging.info("Data processed successfully")

        except json.JSONDecodeError as e:
            logging.error(f"Error decoding JSON data: {e}")
        except Exception as e:
            logging.error(f"Error processing data: {e}")

    except redis.RedisError as e:
        logging.error(f"Redis connection error: {e}")
    except Exception as e:
        logging.error(f"Unexpected error: {e}")

def store_processing_result(result: Dict[str, Any]) -> None:
    """存儲處理結果"""
    try:
        # 連接到 Redis
        redis_client = redis.Redis(
            host=REDIS_HOST,
            port=REDIS_PORT,
            db=REDIS_DB
        )

        # 生成結果鍵
        from datetime import datetime
        result_key = f"result:{datetime.utcnow().isoformat()}"

        # 存儲結果
        redis_client.setex(
            result_key,
            3600,  # 1小時過期
            json.dumps(result)
        )
        
        logging.info(f"Result stored with key: {result_key}")

    except Exception as e:
        logging.error(f"Error storing result: {e}")
        raise
