"""允许 python3 -m config_audit 直接运行实验。"""
from config_audit.runner import main

if __name__ == "__main__":
    raise SystemExit(main())
