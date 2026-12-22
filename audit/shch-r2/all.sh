# all.sh <код> [down|crowd] : главные сценарии
cd /home/claude/w/mem; d=$1
f() { grep -v == | sed -E 's/ \(хуже.*толпа/ | толпа/; s/процессор.*//' | sed "s/^/$1 /"; }
if [ "$2" != crowd ]; then
SBC=0.5 SBP=0.0625 CMS=60 python3 st.py $d down:100,down:100,down:32 | f 120
SBC=0.5 SBP=0.0625 CMS=20 RATE=0 QKB=65536 python3 st.py $d down:100,down:100,down:300 | f 40x
SBC=0.5 SBP=0.0625 CMS=60 RATE=0 QKB=65536 python3 st.py $d down:100,down:100 | f 120x; fi
if [ "$2" != down ]; then SBC=1 SBP=0.25 CMS=20 python3 st.py $d paused:30,paused:60,paused:100,paused:100,stuck:60,stuck:100,stuck:100 | f 40; fi
