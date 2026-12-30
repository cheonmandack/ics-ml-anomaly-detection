# ICS SIEM 설치

대상은 Ubuntu 22.04, Python 3.10, 격리된 실습망의 PLC와 SCADA 두 호스트다. 각 호스트에 이 저장소를 내려받는다. 아래는 VM에서 확인한 구성으로 새 VM에서의 전체 설치는 아직 검증하지 않았다.

## PLC

1. plc 계정으로 /home/plc에 OpenPLC v3를 설치한다. 기존 VM에서 사용한 [OpenPLC 소스](https://github.com/thiagoralves/OpenPLC_v3/tree/a931181e8b81e36fadf7b74d5cba99b73c3f6d58)를 고정한다.

```bash
cd /home/plc
git clone https://github.com/thiagoralves/OpenPLC_v3.git
cd OpenPLC_v3
git checkout a931181e8b81e36fadf7b74d5cba99b73c3f6d58
./install.sh linux
```

2. 저장소 루트에서 `bash deploy/plc/install.sh`를 실행한다. 이 스크립트는 OpenPLC 가상환경에 필요한 패키지를 설치하고 PSM 코드와 입력 CSV를 배치한다. /home/plc/control3.csv가 이미 있으면 기존 값을 유지한다.
3. OpenPLC 웹 UI에서 Python on Linux (PSM) 하드웨어를 선택하고 `deploy/plc/759547.st`를 Water Tank로 업로드해 컴파일한다. Modbus TCP 502를 설정하고 Start PLC를 누른다. 원본은 plc.xml과 beremiz.xml이다. RUN 자동 시작은 기본적으로 꺼져 있었다.
4. CSV의 %IX0.0이 1일 때 수위 %QW0이 0~100 사이에서 변하고 %QX0.0이 전환되는지 확인한다. PSM은 100ms, 제어 태스크는 20ms 주기다.

## SCADA

1. Ubuntu 패키지 snort 2.9.15.1, snort-rules-default, tshark 3.6.2, tcpdump, iproute2, curl, python3-venv와 Elastic Stack 7.17.29의 Elasticsearch, Kibana, Logstash, Filebeat를 설치한다. 기존 VM은 HTTP localhost:9200, Beats localhost:5044를 사용한다. 해당 서비스와 로그 접근은 실습망으로 제한한다.
2. 저장소 루트에서 다음을 실행한다.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
cp .env.example .env
```

3. .env의 PLC_IP, SCADA_IP, OT_IFACE, PCAP_IFACE를 실제 주소 및 장치명으로 바꾼다. SCADA_IP는 OT_IFACE의 IPv4 주소다. PCAP_IFACE는 네트워크 분석용 인터페이스로, 해당 인터페이스에 IPv4 주소 하나가 있어야 한다. 두 호스트의 시간을 동기화한다.
4. `sudo bash deploy/scada/install.sh`로 설정을 검사하고 적용한다. 기존 설정은 .siem-backup으로 보존한다. 설치되지 않은 선택 규칙은 목록을 출력하고 제외한다. 기존 VM과 동일한 경고가 필요하면 누락된 규칙도 확보한다. 별도의 Logstash 파이프라인이 있다면 중복 입력을 확인한다.
5. 일반 사용자로 `bash scripts/start-demo.sh start`를 실행하고 `bash scripts/start-demo.sh status` 및 demo-run 로그를 확인한다. 종료는 `bash scripts/start-demo.sh stop`이다. 시작 시각 파일이 없으면 현재 UTC 시각부터 처리한다. 과거 기록을 읽으려면 첫 실행 전에 SIEM_START_UTC를 설정한다. 기존 체크포인트가 우선한다. 분류가 없거나 목록에 없는 Snort 경고는 Unknown Traffic으로 처리하며 불완전한 레코드는 건너뛴다.
6. 아래 절차에 따라 Kibana 대시보드를 가져온다.

## Kibana 대시보드

SCADA VM의 Kibana 7.17.29에서 복구한 [저장 객체](scada/kibana.ndjson)에는 대시보드 3개, 데이터 뷰 7개, 저장된 검색 5개, Lens 5개, 시각화 2개가 포함된다.

1. Kibana의 **Stack Management → Saved Objects → Import**에서 `deploy/scada/kibana.ndjson`을 선택한다. 기존 환경에 같은 ID가 있으면 덮어쓰기 전에 별도로 내보낸다.
2. **Dashboard**에서 `PLC Monitoring`, `scada`, `scada_복사본`을 연다. 데이터가 수집된 시간대를 선택한다.
3. 빈 패널이 있으면 Discover에서 `plc3-data`, `snort-logs-*`, `anomaly-plc3`, `anomaly-snort`, `network-ml-anomaly-v2`, `anomaly-modbus-v5`의 문서를 확인한다. 실제 경고와 트래픽이 있어야 해당 결과가 생성된다.

현재 실행 스크립트에 맞춰 Modbus와 네트워크 데이터 뷰를 각각 v5와 v2 인덱스로 연결했다. 기존 실습 IP가 고정된 Snort 경고 추이와 네트워크 유입 이상탐지 패널은 IP 필드가 있는 모든 이벤트를 집계한다. 특정 호스트만 보려면 해당 패널의 Lens 필터에서 주소를 지정한다.

## Scada-LTS 물탱크 화면

SCADA VM의 Scada-LTS 2.7.8.1에서 확인한 `example3-modbus` 화면을 [가져오기용 JSON](scada/scada-lts/water-tank.json)으로 재구성했다. 기존 MySQL에서 읽은 화면 배치, 데이터 포인트와 Modbus 설정을 사용했다. Scada-LTS와 MySQL은 별도로 설치하고 기본 그래픽 세트 `Tank`, `Valvula-on-off`가 있는지 확인한다.

1. 저장소 루트에서 아래 예시의 주소와 사용자 이름을 실제 PLC IPv4 주소와 기존 Scada-LTS 계정으로 바꿔 실행한다.

   ```bash
   python3 deploy/scada/scada-lts/render.py 10.0.0.2 operator > /tmp/water-tank.json
   ```

2. Scada-LTS의 **Import/Export**에서 생성한 JSON 내용을 붙여넣고 가져온다. 기존 항목과 XID가 같으면 갱신될 수 있으니 기존 구성은 먼저 내보낸다.
3. **Data Sources**에서 `example3-modbus`의 연결 상태를 확인하고 **Graphical Views**에서 같은 이름의 화면을 연다. OpenPLC가 RUN 상태라면 왼쪽 INPUT, 가운데 RESULT(수위 0~100), 오른쪽 VALVE가 표시된다. Modbus TCP 502, 슬레이브 1, 각 주소의 오프셋 0을 사용한다.

JSON 생성과 포인트 연결은 확인했지만 실제 Scada-LTS에서 가져오기와 표시를 검증하지는 않았다. MySQL DB, Elasticsearch 실험 이력, 계정과 실제 .env는 별도로 비공개 백업한다.
