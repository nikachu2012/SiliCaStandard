# SiliCa Standard

`SiliCa Standard` は、JIS X 6319-4 (`FeliCa`) 互換の非接触型 IC カードです。
[SiliCa](https://github.com/19AJ137/SiliCa) (ATtiny1616 版) の考え方を `STM32L071CBT6` に移したもので、
外部電源を持たず、カードリーダの磁界からの給電だけで動作します。クロックも搬送波 (13.56 MHz) をそのまま使います。

![基板](docs/img/board_top.png)

## 概要

`FeliCa Standard` のカードと同じブロック構造 (システム / エリア / サービス / ユーザーブロック) を
データ EEPROM に持ち、ファームウェアでコマンドに応答します。

- Polling / Request Service / Request Response / Read・Write Without Encryption /
  Search Service Code / Request System Code / Reset Mode / Echo
- DES の相互認証 (Authentication1/2) と暗号化 Read / Write
- AES の相互認証 (Authentication1/2 v2) と Read / Write v2、Request Service v2
- 複数システム、オーバーラップサービス、サイクリックサービス、高速書き込み (二重化ブロック)
- コマンド履歴 (RAM とフラッシュに残し、RF か SWD で読み出せる)
- 未発行の状態では SiliCa と同じ構成 (System Code `12FC` の NFC Forum Type 3 Tag) になり、
  SiliCa の `write.py` / `read.py` / `check.py` がそのまま使えます

動作の確認は RC-S380 (nfcpy) で行っています。詳しい仕組みと確認した範囲は
[`Core/Src/felica_poll_emu.c`](Core/Src/felica_poll_emu.c) の先頭のコメントにあります。

## リポジトリの構成

| パス | 内容 |
|---|---|
| `Core/` | ファームウェア本体。カードの処理は `Core/Src/felica_poll_emu.c` にまとまっています |
| `Drivers/` | STM32L0 HAL / CMSIS (STMicroelectronics / Arm 提供。ビルドに必要な部分だけ) |
| `SiliCa Standard.ioc`, `.project`, `.cproject` | STM32CubeMX / STM32CubeIDE のプロジェクト |
| `tools/` | ビルド、カードの発行 (`silica_fs.py`)、コマンド履歴の表示 (`silica_hist.py`) など |
| `host_test/` | PC 上で動かす試験。ファームのコマンド処理をそのままコンパイルして確かめます |
| `hardware/` | 基板 v1.0.0 の KiCad プロジェクトと、発注用データ (`production/v1.0.0`, `production/v0.0.2`) |
| `docs/hw_demod/` | ハードウェアで復調する構成の検討メモ (SPICE のみ。実機では未確認) |

## ハードウェア

KiCad 10 のプロジェクトが `hardware/` にあります。回路図は
[`docs/img/SiliCa_Standard.svg`](docs/img/SiliCa_Standard.svg)、部品表は
[`hardware/production/v1.0.0/`](hardware/production/v1.0.0/) を参照してください。

- MCU: STM32L071CBT6 (LQFP-48)。HSE バイパス入力にアンテナの搬送波を入れています
- 電源: アンテナ → ショットキー整流 → シャントレギュレータ (CJ431)
- 受信: 包絡線 (ENV) を ADC で搬送波に同期してサンプリングし、ソフトウェアで Manchester 復調
- 送信: SPI1 スレーブの MISO で負荷変調 (SCK と NSS は基板上で自分のタイマ / GPIO から供給)
- J1: SWD (1 NRST / 2 SWCLK / 3 SWDIO / 4 GND / 5 VCC)

VCC–GND 間の 10 µF (C10) が無いと VCC が発振して受信できません。v1.0.0 には入っています。

`hardware/production/v0.0.2/` は試作版 (シルクは TEST v0.0.2) の発注用データです。v1.0.0 との違いは、
C10 が無いことと、使っていない R3 / C5 (COMP2 用の平均値回路) があることです。
v0.0.2 の基板で動かすときは、VCC–GND 間 (J1 の 5 番と 4 番など) に 10 µF を足してください。

## ビルド

`arm-none-eabi-gcc` (newlib-nano 付き。STM32CubeIDE に同梱のものなど) が必要です。

```sh
tools/build.sh            # build/ に SiliCa_Standard_fs.hex などができる
TC=/path/to/toolchain/bin tools/build.sh    # ツールチェーンが PATH に無いとき
```

- `SiliCa_Standard_fs.hex`: 13.56 MHz 動作 (既定)
- `SiliCa_Standard_fs_27M12.hex`: PLL で 27.12 MHz 動作 (`-DCPU_MUL=2u`。実験用)

STM32CubeIDE でプロジェクトとして開いてビルドすることもできます。

## 書き込み

基板には電源が無いので、**リーダの磁界に載せた状態で** ST-Link (SWD) をつなぎます。
磁界を出し続けるには `tools/field_on.py` が使えます。

```sh
python3 tools/field_on.py 600 /tmp/field &      # RC-S380 の磁界を 600 秒出す (ファイルを消すと止まる)
STM32_Programmer_CLI -c port=SWD mode=HOTPLUG -w build/SiliCa_Standard_fs.hex -v
```

HOTPLUG でつながらない、または書き込みに失敗するときは、磁界を出したまま
`-c port=SWD mode=UR reset=HWrst freq=1000` (リセット下で接続) を試してください。

## カードの発行

`tools/silica_fs.py` で、レイアウトファイル (テキスト) からカードの中身を作ります。
書式は `python3 tools/silica_fs.py --help` とファイル先頭の説明、`tools/example_*.txt` を見てください。

```sh
python3 tools/silica_fs.py dump                              # カードの構造を表示
python3 tools/silica_fs.py format tools/example_layout.txt   # レイアウトのとおりに発行
python3 tools/silica_fs.py format layout.txt --image out.bin # カードに書かずにイメージを作る
python3 tools/silica_fs.py write out.bin                     # イメージを RF で書き込む (書く前の中身は保存される)
```

Python のツールは [nfcpy](https://github.com/nfcpy/nfcpy) を使います。暗号を扱うものは
[pycryptodome](https://pypi.org/project/pycryptodome/) も必要です。

## 試験

ファームのコマンド処理は `HOST_TEST` を定義すると PC 上でコンパイルできます。

```sh
cd host_test
cc -Wall -Wno-unused-function -O1 -fsanitize=address,undefined -o aes_unit aes_unit.c && ./aes_unit
cc -Wall -Wno-unused-function -O1 -fsanitize=address,undefined -o hist_test hist_test.c && ./hist_test
cc -Wall -Wno-unused-function -O1 -fsanitize=address,undefined -o rx_test rx_test.c && ./rx_test

python3 ../tools/silica_fs.py format ../tools/example_layout.txt --image image.bin
python3 ../tools/silica_fs.py format ../tools/example_fast_layout.txt --image fast.bin
cc -Wall -Wno-unused-function -O1 -fsanitize=address,undefined -o fs_test fs_test.c && ./fs_test image.bin fast.bin

cc -O1 -o card_sim card_sim.c
python3 ../tools/silica_fs.py format ../tools/example_keys.txt --image keys.bin
python3 auth_test.py ./card_sim keys.bin
python3 write_test.py ./card_sim
```

各ファイルの先頭に、使い方と確かめている内容を書いてあります。

## 注意事項

本プロジェクトは、学術的および実験的な目的で提供しており、商業利用や実際の運用を目的としたものではありません。

- このリポジトリには、実在するカードのデータや鍵は含めていません。例のレイアウトにある鍵は試験用に決めた値です。
- 他人のカードや、権限の無いシステムに対して使わないでください。

## 謝辞・ライセンス

- アプリケーション層は [SiliCa](https://github.com/19AJ137/SiliCa) (19AJ137 氏) の移植から出発しています。
- 暗号まわりの確認には [felica-rs](https://github.com/soltia48/felica-rs) (soltia48 氏) を使いました。
- このリポジトリは [MIT License](LICENSE) です。ただし `Drivers/` 以下は STMicroelectronics および Arm のもので、
  それぞれのフォルダにあるライセンスに従います。

---

```
FeliCaは、ソニー株式会社が開発した非接触ICカードの技術方式です。
FeliCaは、ソニーグループ株式会社の登録商標です。
本文では™、®は明記していません。
```
