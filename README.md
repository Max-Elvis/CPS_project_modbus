# CPS Project - Attacks on Modbus

## Setup

- *server/* contains the Dockerfile and python script for the field device
- *client/* contains the Dockerfile and python script for a legitimate client device requesting information from the field device
- *attacker/* contains the Dockerfile and several scripts to perform attacks against the MODBUS TCP setup
- *docker-compose.yml* puts the containers onto a shared network, allowing for communication

## How to run

```bash
docker-compose up -d --build
docker exec -it attacker bash
```
