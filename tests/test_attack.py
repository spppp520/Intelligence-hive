import requests
import json
import time
import random
from datetime import datetime, timedelta
import uuid

# API 端點
API_URL = "http://localhost:8000/ingest"

# 模擬的攻擊類型
ATTACK_TYPES = [
    "sql_injection",
    "xss",
    "path_traversal",
    "rce",
    "lfi",
    "backdoor",
    "shell_injection"
]

# 模擬的國家列表
COUNTRIES = [
    {"country": "Taiwan", "city": "Taipei", "lat": 25.0330, "lon": 121.5654},
    {"country": "China", "city": "Beijing", "lat": 39.9042, "lon": 116.4074},
    {"country": "Japan", "city": "Tokyo", "lat": 35.6762, "lon": 139.6503},
    {"country": "USA", "city": "New York", "lat": 40.7128, "lon": -74.0060},
    {"country": "Russia", "city": "Moscow", "lat": 55.7558, "lon": 37.6173}
]

def generate_attack_data():
    """生成模擬的攻擊數據"""
    # 選擇1-3種攻擊類型
    attack_types = random.sample(ATTACK_TYPES, random.randint(1, 3))
    
    # 為每種攻擊類型生成次數
    attack_count = {attack: random.randint(1, 5) for attack in attack_types}
    
    # 選擇一個隨機的位置
    location = random.choice(COUNTRIES)
    
    # 生成隨機的請求頻率
    requests_per_second = random.randint(1, 20)
    time_between_requests = random.uniform(0.1, 2.0)
    
    return {
        "sess_uuid": str(uuid.uuid4()),
        "peer_ip": f"192.168.{random.randint(1, 254)}.{random.randint(1, 254)}",
        "peer_port": random.randint(1024, 65535),
        "user_agent": random.choice([
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "Mozilla/5.0 (Linux; Android 10) AppleWebKit/537.36",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 13_2_3)",
            "Python-urllib/3.8"
        ]),
        "snare_uuid": str(uuid.uuid4()),
        "start_time": datetime.now().isoformat(),
        "requests_in_second": requests_per_second,
        "approx_time_between_requests": time_between_requests,
        "accepted_paths": random.randint(0, 10),
        "errors": random.randint(0, 5),
        "hidden_links": random.randint(0, 3),
        "attack_types": attack_types,
        "attack_count": attack_count,
        "location": {
            "country": location["country"],
            "city": location["city"],
            "latitude": location["lat"],
            "longitude": location["lon"]
        }
    }

def simulate_attacks(num_attacks=10, delay=1):
    """模擬多次攻擊"""
    print(f"開始模擬 {num_attacks} 次攻擊...")
    
    for i in range(num_attacks):
        attack_data = generate_attack_data()
        try:
            response = requests.post(API_URL, json=attack_data)
            if response.status_code == 200:
                print(f"攻擊 {i+1}/{num_attacks} 模擬成功")
                print(f"攻擊類型: {', '.join(attack_data['attack_types'])}")
                print(f"來源: {attack_data['location']['country']}")
                print("-" * 50)
            else:
                print(f"攻擊 {i+1} 模擬失敗: {response.status_code}")
                print(response.text)
        except Exception as e:
            print(f"發送攻擊數據時出錯: {e}")
        
        # 等待指定的延遲時間
        time.sleep(delay)

if __name__ == "__main__":
    print("蜜罐攻擊模擬器")
    print("=" * 50)
    
    while True:
        try:
            num = int(input("請輸入要模擬的攻擊次數 (0 表示退出): "))
            if num == 0:
                break
                
            delay = float(input("請輸入攻擊之間的延遲秒數 (建議 1-5 秒): "))
            simulate_attacks(num, delay)
            
        except ValueError:
            print("請輸入有效的數字！")
        except KeyboardInterrupt:
            print("\n模擬已停止")
            break
        
    print("模擬結束")