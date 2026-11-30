# CPS Project - Attacks on Modbus

This projects simulates a MODBUS TCP environment using several Docker containers. Client, field device and attacker are connected using a bridge network, resembling a realistic switched network. The client requests the contents of the holding registers every 5 seconds, while the attacker has different python scripts to perform various attacks.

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

The output of the client container can be viewed using 

```bash
docker logs modbus-master -f
```
