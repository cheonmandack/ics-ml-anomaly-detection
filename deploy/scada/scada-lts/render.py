"""Render a Scada-LTS import for an existing user and PLC address."""
import argparse
import ipaddress
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plc", type=ipaddress.IPv4Address)
    parser.add_argument("user", help="Existing Scada-LTS username")
    args = parser.parse_args()
    if not args.user.strip() or args.plc in ipaddress.IPv4Network("192.0.2.0/24"):
        parser.error("Use an existing username and a real lab PLC address")
    template = Path(__file__).with_name("water-tank.json")
    config = json.loads(template.read_text(encoding="utf-8"))
    config["dataSources"][0]["host"] = str(args.plc)
    config["graphicalViews"][0]["user"] = args.user
    print(json.dumps(config, indent=2))


if __name__ == "__main__":
    main()
