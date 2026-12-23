#!/bin/bash
# 全条件を回して results.txt を作る (8 並列で 1〜2 分)。  bash run_all.sh
cd "$(dirname "$0")"
{
  for e in 1.7 2 3 5 10 20; do for d in 0.10 0.30; do echo "python3 demod_sim.py dual $e $d"; done; done
  for e in 1.7 2 3 5 10 20; do echo "python3 demod_sim.py new $e 0.10"; done
  for e in 2 3 5 20; do echo "python3 demod_sim.py orig $e 0.10"; done
  # 内蔵 COMP2 で代用した場合 (オフセット最大 ±20 mV、遅延 約 1 us、ヒステリシスなし)
  for e in 1.7 2 5 20; do echo "OFS=20e-3 HYS=4e-3 TD=1e-6 python3 demod_sim.py dual $e 0.10"; done
} | xargs -P 8 -I{} sh -c '{} 2>&1' | grep -v -i -E 'fontconfig|spinit' | sort -t= -k1,1 -k3,3 -k4,4n > results.txt
cat results.txt
