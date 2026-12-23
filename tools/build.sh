#!/bin/bash
# ファームをビルドする (STM32CubeIDE を使わずにコマンドラインで)。
#
#   tools/build.sh [出力先 (既定: build)]
#
# 出力先に 2 種類できる:
#   SiliCa_Standard_fs.{elf,hex}         13.56 MHz 動作 (既定)
#   SiliCa_Standard_fs_27M12.{elf,hex}   PLL で 27.12 MHz 動作 (-DCPU_MUL=2u)
#
# arm-none-eabi-gcc (newlib-nano 付き) が要る。PATH に無ければ TC にツールチェーンの bin を指定する:
#   TC=/path/to/gnu-tools-for-stm32/tools/bin tools/build.sh
cd "$(dirname "$0")/.." || exit 1
S="${1:-build}"
P="${TC:+$TC/}arm-none-eabi-"
CF="-mcpu=cortex-m0plus -std=gnu11 -g3 -DDEBUG -DUSE_HAL_DRIVER -DSTM32L071xx -ICore/Inc -IDrivers/STM32L0xx_HAL_Driver/Inc -IDrivers/STM32L0xx_HAL_Driver/Inc/Legacy -IDrivers/CMSIS/Device/ST/STM32L0xx/Include -IDrivers/CMSIS/Include -O2 -ffunction-sections -fdata-sections -Wall --specs=nano.specs -mfloat-abi=soft -mthumb"
for V in "fs:" "fs_27M12:-DCPU_MUL=2u"; do
  N=${V%%:*}; D=${V#*:}; B=$S/build_$N; mkdir -p "$B"
  for c in Core/Src/*.c Drivers/STM32L0xx_HAL_Driver/Src/*.c Core/Startup/*.s; do
    "${P}gcc" $CF $D -c "$c" -o "$B/$(basename "${c%.*}").o" || exit 1
  done
  "${P}gcc" "$B"/*.o -mcpu=cortex-m0plus -TSTM32L071CBTX_FLASH.ld --specs=nosys.specs -Wl,-Map="$B/out.map" -Wl,--gc-sections -static --specs=nano.specs -mfloat-abi=soft -mthumb -Wl,--start-group -lc -lm -Wl,--end-group -o "$S/SiliCa_Standard_$N.elf" 2>&1 | grep -v "RWX\|not implemented\|will always fail\|^$\|in function"
  [ -f "$S/SiliCa_Standard_$N.elf" ] || exit 1
  "${P}objcopy" -O ihex "$S/SiliCa_Standard_$N.elf" "$S/SiliCa_Standard_$N.hex"
  "${P}size" "$S/SiliCa_Standard_$N.elf"
done
