# Filename-encoding override test fixtures

每份夹具都是两个条目：`readme.txt`（内容 `hello`）与 GBK 名字节的
`会议记录.docx`（内容 `report`）。夹具只含数据；仓库不实现任何归档写入器，
生成代码仅存在于测试里。

| 文件 | 格式 | 名字节 | 说明 |
|---|---|---|---|
| `gbk-names.zip` | ZIP（存储） | 原始 GBK 字节 | 无 EFS 标志，自动探测识别为 GBK |
| `gbk-flagged.zip` | ZIP（存储） | 原始 GBK 字节 | EFS（UTF-8）标志误置；标志与字节矛盾时以字节为准，自动探测识别为 GBK |
| `gbk-names.tar` | TAR (GNU) | 原始 GBK 字节 | 自动探测识别为 GBK |
| `gbk-names.tar.gz` | gzip 压缩的 TAR | 内层 TAR 同上 | |
| `gbk-names.7z` | 7z | GBK 字节逐码位提升的乱码（UTF-16） | 7z 名称恒为 Unicode，`Fixed` 覆盖按单字节重解读还原 |
| `gbk-names.rar` | RAR5 | 原始 GBK 字节 | 由 `testdata/rar/sample.rar` 改写，见下 |

## Regenerating

全部夹具由 `crates/zex-formats/tests/encoding_override.rs` 的忽略测试重建：

```powershell
cargo test -p zex-formats --test encoding_override -- --ignored regen_fixtures
```

- ZIP 夹具由测试内手写的最小「存储」ZIP 组装（`zip` crate 的 writer 只写
  UTF-8 + EFS 标志，造不出原始 GBK 名字节）。
- TAR / tar.gz 夹具由 `tar` / `flate2` 写入，名字节直接写 GNU 头的 name 域。
- 7z 夹具由 `sevenz-rust2` 的 writer 写入（名称字符串为 GBK 字节的
  Latin-1 逐码位提升形态）。

## The RAR fixture

WinRAR 7.30 无法生成 RAR4 归档（不接受 `-ma4`，见 `rar_fmt.rs` 的
`open_engine` 文档），因此 `gbk-names.rar` 由 `testdata/rar/sample.rar`
（WinRAR 7.30 生成的 RAR5）逐字节改写而来：把 `中文名.txt` 的名称字节替换
为等长的 GBK `会议记录.docx`（各 13 字节），并重算所在块的头部 CRC32。
RAR5 里这类非 UTF-8 名称字节走 `decode_entry_name` 的同一条解码路径
（与 RAR4 旧式单字节名称完全相同），因此覆盖语义与真实 RAR4 乱码包一致
（推断自共享的解码路径，未经 RAR4 二进制验证）。
仓库没有任何二进制级的 RAR4 夹具（WinRAR 5.0+ 已无法创建 RAR4），该路径
仅有 `rar_fmt.rs` 里 `decodes_legacy_rar4_gbk_name_bytes` 的单元级覆盖。

The fixtures are data only; the project does not ship or invoke WinRAR.
