"""
Basic Modbus TCP client 

Polls the field device in a constant loop
"""
import time
from datetime import datetime
from pymodbus.client import ModbusTcpClient

SERVER_HOST = "modbus-server"
SERVER_PORT = 502

START_ADDRESS = 0
REGISTER_COUNT = 10
POLL_INTERVAL = 5  # seconds

def main():
    client = ModbusTcpClient(SERVER_HOST, port=SERVER_PORT)
    while True:
        if client.connect():
            rr = client.read_holding_registers(START_ADDRESS, REGISTER_COUNT)
            timestamp = datetime.now().isoformat(timespec="seconds")
            if not rr.isError():
                print(f"[{timestamp}] Holding registers: {rr.registers}")
            else:
                print(f"[{timestamp}] Read error: {rr}")
        else:
            print("Connection failed, retrying...")
        time.sleep(POLL_INTERVAL)

if __name__ == "__main__":
    main()