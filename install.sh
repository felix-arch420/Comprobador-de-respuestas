#!/data/data/com.termux/files/usr/bin/bash
# ============================================================
# PacketCheck Pro - Instalador mínimo para GitHub / Termux
# Autor: null_ptr_404 🐉
# ============================================================

VERDE="\033[0;92m"
AZUL="\033[0;94m"
ROJO="\033[0;91m"
RESET="\033[0m"

echo -e "${AZUL}=============================================="
echo "  PACKETCHECK PRO — INSTALADOR"
echo "==============================================${RESET}"

echo -e "\n${AZUL}[1/3] Instalando Python...${RESET}"
pkg install -y python >/dev/null 2>&1 || true
echo -e "${VERDE}    OK${RESET}"

echo -e "${AZUL}[2/3] Instalando colorama (opcional)...${RESET}"
pip install --quiet --disable-pip-version-check colorama >/dev/null 2>&1 || true
echo -e "${VERDE}    OK${RESET}"

echo -e "${AZUL}[3/3] Permisos y carpeta resultados/...${RESET}"
chmod +x packetcheck.py 2>/dev/null || true
mkdir -p resultados
echo -e "${VERDE}    OK${RESET}"

echo
echo -e "${VERDE}=============================================="
echo "  ✅ INSTALACIÓN COMPLETADA"
echo "==============================================${RESET}"
echo
echo -e "Ejecuta: ${VERDE}python packetcheck.py${RESET}"
