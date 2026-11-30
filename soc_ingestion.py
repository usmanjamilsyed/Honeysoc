import redis
import json
import hashlib

from redis_config import create_client

r = create_client()

print("HoneySOC Secure Engine Online. Initializing Hash Chain...")

previous_hash = hashlib.sha256(b"HoneySOC_Genesis_Block").hexdigest()

while True:
    try:
        log_data = r.brpop('soc_queue', timeout=5)
        
        if log_data:
            queue_name, data = log_data
            parsed_log = json.loads(data.decode('utf-8'))
            
            log_string = json.dumps(parsed_log, sort_keys=True)
            chain_data = log_string + previous_hash
            
            current_hash = hashlib.sha256(chain_data.encode('utf-8')).hexdigest()
            
            print(f"\n[+] LATCHED: {parsed_log['attack_type']} from {parsed_log['attacker_ip']}")
            print(f"    [-] Prev Link : {previous_hash[:20]}...")
            print(f"    [-] Curr Link : {current_hash[:20]}...")
            
            previous_hash = current_hash
            
        else:
            print("Queue is empty, waiting for new attacks...")
            
    except KeyboardInterrupt:
        print("\nEngine stopped by user.")
        break
