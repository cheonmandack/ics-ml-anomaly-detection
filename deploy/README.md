# ICS SIEM 재설치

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
6. Kibana에서 plc3-data, snort-logs-*, anomaly-plc3, anomaly-snort, network-ml-anomaly-v2, anomaly-modbus-v5를 확인한다. 실제 경고 및 트래픽이 있어야 해당 결과가 생성된다. 기존 대시보드와 이력은 별도 내보내기 또는 스냅샷이 필요하다.

SCADA의 Scada-LTS 웹 화면과 MySQL DB, 기존 Kibana 저장 객체, 실험 데이터, 계정과 실제 .env는 이 설치에 포함하지 않는다. 기존 VM에서 사용한 실험 기록과 화면을 보존하려면 비공개로 별도 백업한다.
