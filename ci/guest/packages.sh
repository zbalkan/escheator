#!/usr/bin/env bash
source "$(dirname "$0")/common.sh"
dnf -y --setopt=install_weak_deps=False install python3 python3-pip python3-setools setools-console policycoreutils selinux-policy-targeted curl tar
rpm -q python3 python3-setools selinux-policy-targeted
python3 -m venv --system-site-packages .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -c 'import sys,duckdb,setools; print(sys.version, duckdb.__version__,setools.__version__)'
