# seedkeytrace


[![ci](https://github.com/xuange-hu/seedkeytrace/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/seedkeytrace/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/seedkeytrace/releases/tag/v1)

**抓到一组 UDS 27 服务的 seed→key 对，不知道 ECU 用哪种算法？seedkeytrace 静态拟合 XOR / 加法 / 移位 / 位反转 / CRC 家族，给出候选算法与逐对验证结果。** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd seedkeytrace
python -m pip install "seedkeytrace @ git+https://github.com/xuange-hu/seedkeytrace@v1"
python -m seedkeytrace --pairs config/pairs.json
python -m seedkeytrace --pairs config/pairs.json --format json
python -m seedkeytrace --pairs config/pairs.json --fail-on high
```

第一条命令输出：

```text
seedkeytrace report
  scanned   : 3
  findings  : 1
  [high    ] SK001 pairs.json:0 xor constant recovered
             evidence: xor=0xA5A5 (matches 3/3 pairs)
```

## 规则表

| ID | 严重度 | 判据 |
|---|---|---|
| SK001 | high | key equals seed XOR a constant across pairs |
| SK002 | high | key equals seed plus a constant modulo word size |
| SK003 | medium | key matches a bit rotation or shift of seed |
| SK004 | info | no simple algorithm fits all pairs; may be table-based |

## 设计要点

- All arithmetic is unsigned and masked to the observed word width; no host-width overflow.
- A family is only reported if it fits every pair; partial fits are omitted, never guessed.
- No consistent family is an explicit info finding, so a table-based ECU is not a silent void.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- text/json 只消费同一个 Report，格式化阶段禁止二次筛选。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 热点交叉

轩哥汽车安全 CTF 主场（UDS DID 解密 / Seed-Key）。证据式输出：每个候选算法标注它命中了哪几组报文，可复核而非信任。

## 许可

MIT — xuange-hu
