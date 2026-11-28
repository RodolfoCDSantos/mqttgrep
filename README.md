# mqttgrep

**mqttgrep** is a fast command-line MQTT traffic analyzer with an interactive ncurses ladder-diagram interface. It is inspired by [sngrep](https://github.com/irontec/sngrep).

![mqttgrep start screen showing client and broker IPs, message count and first timestamp](mqtt01.png)

*Start screen: after loading a capture file, mqttgrep shows the client and broker IP addresses, the number of messages exchanged and the timestamp of the first message.*

![mqttgrep ladder diagram with timestamps, arrows, message contents and raw hex payload](mqtt02.png)

*Ladder diagram: timestamps, client and broker IPs, arrows showing the origin and destination of each message with its content, and the raw hexadecimal payload in the footer.*

## Features

- Analyze MQTT traffic from PCAP files or a live network interface
- Interactive terminal user interface built with ncurses
- Ladder diagram for client/broker MQTT exchanges
- Recognizes CONNECT, CONNACK, PUBLISH, PUBACK, SUBSCRIBE, SUBACK, UNSUBSCRIBE, UNSUBACK, PINGREQ, PINGRESP and DISCONNECT
- Shows topic, QoS, retain flag and payload size when available
- Raw hexadecimal inspection
- Default MQTT TCP port: 1883

## Build

### Debian / Ubuntu / Kali Linux

```bash
sudo apt update
sudo apt install -y build-essential cmake git libpcap-dev libncurses-dev
git clone https://github.com/RodolfoCDSantos/mqttgrep.git
cd mqttgrep
cmake -S . -B build
cmake --build build
```

### Teltonika RUT950 / RUT955 (RutOS 7.x)

Prebuilt `.ipk` packages for `mips_24kc` are available in the [Releases](https://github.com/RodolfoCDSantos/mqttgrep/releases) page. See [docs/RUTOS_INSTALL.md](docs/RUTOS_INSTALL.md) for installation instructions.

## Usage

### Analyze a PCAP file

```bash
./build/mqttgrep -r capture.pcap
```

### Capture live traffic

```bash
sudo ./build/mqttgrep -i eth0
```

### Use a custom MQTT port

```bash
./build/mqttgrep -r capture.pcap -p 8883
```

### Apply a BPF filter

```bash
sudo ./build/mqttgrep -i eth0 -f "tcp port 1883"
```

## Interface

The conversation list shows detected MQTT TCP conversations. Select one and press `Enter` to open the ladder diagram.

- Cyan: message sent by the MQTT client
- Yellow: message sent by the MQTT broker
- Red: malformed or unsupported MQTT packet
- `Enter`: show or hide the raw hexadecimal payload
- `Up/Down` or `j/k`: select a message
- `PgUp/PgDn`: scroll
- `q`: return or exit

## License

This project is released under the MIT License.

## Credits

mqttgrep is an independent implementation inspired by [sngrep](https://github.com/irontec/sngrep), developed by Irontec.

---

# mqttgrep (Português brasileiro)

**mqttgrep** é um analisador rápido de tráfego MQTT para linha de comando, com interface interativa em ncurses e diagrama de escada. É inspirado no [sngrep](https://github.com/irontec/sngrep).

![Tela inicial do mqttgrep com IPs do cliente e do broker, quantidade de mensagens e timestamp da primeira mensagem](mqtt01.png)

*Tela inicial: ao carregar um arquivo de captura, o mqttgrep mostra os IPs do cliente e do broker, a quantidade de mensagens trocadas e o timestamp da primeira mensagem.*

![Diagrama de escada do mqttgrep com timestamps, setas, conteúdo das mensagens e conteúdo hexadecimal](mqtt02.png)

*Diagrama de escada: timestamps, IPs do cliente e do broker, setas indicando a origem e o destino das mensagens com o seu conteúdo e, no rodapé, o conteúdo em hexadecimal.*

## Recursos

- Analisa tráfego MQTT de arquivos PCAP ou de uma interface de rede em tempo real
- Interface de terminal interativa construída com ncurses
- Diagrama de escada para trocas entre cliente e broker MQTT
- Reconhece CONNECT, CONNACK, PUBLISH, PUBACK, SUBSCRIBE, SUBACK, UNSUBSCRIBE, UNSUBACK, PINGREQ, PINGRESP e DISCONNECT
- Exibe tópico, QoS, flag retain e tamanho do payload quando disponíveis
- Inspeção do conteúdo hexadecimal bruto
- Porta TCP padrão do MQTT: 1883

## Compilação

### Debian / Ubuntu / Kali Linux

```bash
sudo apt update
sudo apt install -y build-essential cmake git libpcap-dev libncurses-dev
git clone https://github.com/RodolfoCDSantos/mqttgrep.git
cd mqttgrep
cmake -S . -B build
cmake --build build
```

### Teltonika RUT950 / RUT955 (RutOS 7.x)

Pacotes `.ipk` pré-compilados para `mips_24kc` estão disponíveis na página de [Releases](https://github.com/RodolfoCDSantos/mqttgrep/releases). Consulte [docs/RUTOS_INSTALL.md](docs/RUTOS_INSTALL.md) para as instruções de instalação.

## Uso

### Analisar um arquivo PCAP

```bash
./build/mqttgrep -r captura.pcap
```

### Capturar tráfego em tempo real

```bash
sudo ./build/mqttgrep -i eth0
```

### Usar uma porta MQTT personalizada

```bash
./build/mqttgrep -r captura.pcap -p 8883
```

### Aplicar um filtro BPF

```bash
sudo ./build/mqttgrep -i eth0 -f "tcp port 1883"
```

## Interface

A lista de conversas mostra as conversas MQTT TCP detectadas. Selecione uma conversa e pressione `Enter` para abrir o diagrama de escada.

- Ciano: mensagem enviada pelo cliente MQTT
- Amarelo: mensagem enviada pelo broker MQTT
- Vermelho: pacote MQTT malformado ou não suportado
- `Enter`: mostra ou oculta o conteúdo hexadecimal bruto
- `Cima/Baixo` ou `j/k`: seleciona uma mensagem
- `PgUp/PgDn`: rola a tela
- `q`: volta ou sai

## Licença

Este projeto é distribuído sob a licença MIT.

## Créditos

O mqttgrep é uma implementação independente inspirada no [sngrep](https://github.com/irontec/sngrep), desenvolvido pela Irontec.
