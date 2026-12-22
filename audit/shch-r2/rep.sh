# rep.sh <код> <CMS> <RATE> <сценарий> <раз>
cd /home/claude/w/mem
for i in $(seq $5); do SBC=${6:-0.5} SBP=${7:-0.0625} CMS=$2 RATE=$3 QKB=${8:-65536} python3 st.py $1 $4 | grep -v == | awk '{printf "%d ", $2}'; done; echo "| $1 $4 дорога $2 скорость $3"
