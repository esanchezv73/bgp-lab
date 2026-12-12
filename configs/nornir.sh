apt update
sleep 1
apt install curl mtr python3-dev build-essential libssl-dev libffi-dev -y
sleep 1
pip install nornir nornir-utils
sleep 1
apt install postgresql-client -y
sleep 1
apt install python3-numpy -y
sleep 1
apt install python3-psycopg2 -y
sleep 1
pip install netmiko
sleep 1
