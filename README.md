# ACCF patch generator

`generate_patches.py` validates an Animal Crossing: City Folk `main.dol` and emits documented bug fixes as Gecko codes, a GCT, Riivolution XML, or an integration manifest. It does not modify the DOL.

## Generate patches from your own game (recommended)

Requirements: Python 3.10 or newer and your own copy of Animal Crossing: City Folk. No commercial game files, Python packages, compiler, or decomp repository are included or required for this workflow. The compiled hook templates live in `profiles/`. The generator compares SHA-1 against the decomp revision catalog. If no hash matches, it prints Custom build and scans aligned instruction signatures before generating both formats. It never changes the input game or installs files into Dolphin automatically.

### Option A: use your own extracted main.dol

In Dolphin, right-click your game > **Properties > Filesystem**, right-click the game (DATA) partition, and select **Extract System Data...**. Find `sys/main.dol` in the extracted files. See [Dolphin extraction instructions](https://lumasworkshop.com/guides/?d=Getting+Started).

Open a terminal in the project directory and run:

```powershell
python patch.py "C:/Games/ACCF/sys/main.dol"
```

You can also pass the extracted folder instead of the DOL, provided it contains exactly one `main.dol`:

```powershell
python patch.py "C:/Games/ACCF" --output my-patches
```

### Option B: use your own disc image

With a recent DolphinTool that supports `extract`, pass the original ISO, WBFS, RVZ or other supported image directly. For example:

```powershell
python patch.py "C:/Games/Animal Crossing.rvz" --dolphin-tool "C:/Dolphin/DolphinTool.exe"
```

On Linux/macOS, use the path to `dolphin-tool`, or omit the option if it is on PATH. This invokes the documented DolphinTool `extract -g` command to extract the game partition into a temporary directory, which is removed when finished. Allow sufficient temporary disk space for the extracted partition. If extraction fails or the installed version lacks this command, use Option A. See the [DolphinTool command documentation](https://github.com/dolphin-emu/dolphin#dolphintool-usage). The actual image extraction has not been tested here; the subprocess integration has been tested with a simulated extractor.

### Output and revision detection

The default output is a new `generated/` directory relative to your terminal's working directory. Use `--output` to select a different new directory. Existing output directories are refused to prevent mixing builds. The generated package contains:

```text
generated/
  generation_report.json
  riivolution/RUUE01_extended.xml
  riivolution/RUUE01_extended.layout.json
  extended/RUUE01_extended.gecko.txt
  extended/RUUE01.ini
  extended/RUUE01.gct
  extended/extended_manifest.json
```

Check your version without generating anything:

```powershell
python patch.py "C:/Games/ACCF/sys/main.dol" --identify
python patch.py --list-versions
```

Revision detection recognizes USA Rev 0/1, PAL Rev 0/1, Japan Rev 1/2, and Korea Rev 1, using the `main.dol` entries from [cf-decomp config/<revision>/build.sha1](https://github.com/ACreTeam/cf-decomp/tree/main/config). Only USA Rev 0 has an extended patch profile; identifying a retail revision does not mean it is ported. You can optionally compare against a local decomp checkout:

```powershell
python patch.py "main.dol" --decomp "C:/dev/cf-decomp" --identify
python patch.py "main.dol" --decomp "C:/dev/cf-decomp" --output my-patches
```

Unknown hashes print `Detected custom build` and automatically search the DOL text sections for unique aligned multi-instruction signatures. This is fuzzy **location** matching, not approximate acceptance of changed instructions. The original patch word must match. The extended network hooks depend on fixed global addresses, code and tables, so the USA Rev 0 section/BSS layout, network code region and table fingerprints must also match; relocated network hooks are rejected rather than guessed. An independent mail hook can relocate if its full signature matches uniquely. The retained three patches use the original contextual signature checks. The generator fails without output when any required signature is missing or ambiguous, or a fixed dependency changes. A custom build is not identified as retail Rev 0 by SHA-1; the report records the actual input hash, custom status, signature verification and compatible target layout. No DOL is shipped.

The supplied custom DOL (SHA-1 `9f00ec6959f407799fe0f6702c8e0dce1307c024`) passed all 29 extended signature matches and the retained three patch checks. Both loader formats were generated successfully; runtime testing is still required.

For installation, follow the next section using files under your new `generated/` directory. Use either Riivolution or Gecko, never both at once.

## Quick start: test Riivolution or Gecko

The `riivolution/RUUE01_extended.xml` and `extended/RUUE01_extended.gecko.txt` in your generated output are two independently loadable versions of the same extended patch set. Paths below are relative to that output directory (or the project root for the bundled reference files). No Python, compiler, DOL extraction, or decomp checkout is required to load the prebuilt files. Use **USA Revision 0 (RUUE01)** only. Back up your save and start from a clean game boot, not a savestate. Use only one patch format per boot; disable unrelated cheats and legacy patches for the initial tests.

| File | Use |
| --- | --- |
| `riivolution/RUUE01_extended.xml` | Extended native Riivolution memory patches |
| `extended/RUUE01_extended.gecko.txt` | Extended Gecko code for manual entry |
| `extended/RUUE01.ini` | Dolphin Gecko settings (alternative to manual entry) |
| `extended/RUUE01.gct` | Gecko/Ocarina binary for a compatible Wii loader |
| `security_patches/RUUE01_00.xml` | Original six-fix Riivolution version, for comparison only |
| `riivolution/RUUE01_extended.layout.json` | Native payload addresses and hook map; not a loader file |

### Dolphin — Riivolution

1. Extract the ZIP to a normal folder. Use a recent [Dolphin desktop release](https://dolphin-emu.org/download/).
2. Stop any running game. Open **Options > Configuration > General** and turn **Enable Cheats** off. This is important because the native payload occupies low memory also used by Gecko/Ocarina.
3. In the Dolphin game list, right-click Animal Crossing: City Folk (USA) and select **Start with Riivolution Patches...**.
4. Click **Open Riivolution XML...** and select `riivolution/RUUE01_extended.xml` from the extracted archive. The XML is self-contained; no extra binary or GCT is needed.
5. Under **ACCF BUGFIXES**, change **Extended patches (USA Rev 0)** from Disabled to Enabled. Click **Start**. Optionally save a preset for later launches.
6. For subsequent tests, launch via the Riivolution dialog or saved preset, not the normal unpatched game entry. If the option does not appear, check the disc region/revision and that you selected the extended XML.

Optional automatic discovery: use **File > Open User Folder** and copy just the XML to `Load/Riivolution/riivolution/RUUE01_extended.xml` (create the directories if necessary). Do not copy the old saved Riivolution configuration. See the [Dolphin Riivolution loading guide](https://lumasworkshop.com/guides/?d=Getting+Started).

### Dolphin — Gecko cheats

1. Stop the Riivolution session completely. Do not start through a Riivolution preset.
2. Open **Options > Configuration > General**, enable **Enable Cheats**, and close the configuration dialog.
3. Right-click Animal Crossing: City Folk in the game list, select **Properties > Gecko Codes**, then **Add New Code**.
4. Enter `ACCF BUGFIXES extended (USA Rev 0)` as the name. Open `extended/RUUE01_extended.gecko.txt` in a text editor and paste all its lines into the code field. Save and tick the checkbox next to the new code.
5. Disable all other Gecko and Action Replay codes for the first run. Close Properties and start the regular game entry normally.

Alternatively, use **File > Open User Folder** and copy `extended/RUUE01.ini` to `GameSettings/RUUE01.ini`. If that file already exists, back it up and merge the `[Gecko]` entry and `[Gecko_Enabled]` line into the existing sections instead of overwriting your settings or creating duplicate sections. Reopen Properties to confirm that the code appears and is enabled. You still need **Enable Cheats** turned on globally.

### Real Wii — Riivolution

Install the [Riivolution homebrew application](https://riivolution.github.io/wiki/Riivolution/) on an SD card as instructed by its documentation. Copy only the extended XML to the SD card so the structure looks like this:

```text
SD:/
  apps/riivolution/boot.dol     (from the Riivolution application)
  riivolution/RUUE01_extended.xml
```

Insert the USA Rev 0 retail disc, launch Riivolution from the Homebrew Channel, select **Enabled** for the extended option, and launch. Do not enable Ocarina or other code handlers alongside it. Real hardware compatibility is not yet verified.

### Real Wii — Gecko/Ocarina

With a Gecko/Ocarina-compatible game loader, copy `extended/RUUE01.gct` to `SD:/codes/RUUE01.gct` (or the loader's configured codes directory). Enable Ocarina/cheats for RUUE01, use the loader's supported hook setting, and launch without Riivolution. The loader must support the entire 4,088-byte GCT and its C2 hooks; loader-specific limits vary and have not been tested here. See the [Gecko code type reference](https://wiigeckocodes.github.io/codetypedocumentation.html).

### Test both formats separately

1. Boot the clean game first and record the baseline. Back up the save before testing.
2. Boot with only Riivolution enabled; verify the title screen, save loading, normal town gameplay, and local interactions.
3. Shut down the emulated console completely, turn Riivolution off, and repeat with only Gecko enabled. Do not reuse savestates between formats.
4. If both pass offline, test ordinary online gameplay on an authorized test environment with consenting peers, including visiting, transfers, notices and scene changes. These are not proven security fixes until validated.
5. Record the format, game revision, Dolphin version, enabled options, and any crash/log details. To check native installation with Dolphin's debugger, compare the hook words and the payload at `0x80001820` with the XML; the native hooks should branch into the range listed in `riivolution/RUUE01_extended.layout.json`. A successful boot by itself does not prove the hooks were installed.

If a format fails, disable it and reboot from the original game. Do not enable both to try to compensate for a failure. The XML uses a low-memory injection area whose persistence and compatibility still require runtime verification.

## Supported executable

Only USA Rev 0 (`RUUE01_00`) has been checked against a clean executable; runtime testing is still pending. Its vanilla DOL has SHA-1 `c87967b9ac0a943ba04ac16d875f5f79b4c46516`. For an unknown hash, both `patch.py` and the extended generator use contextual signatures and fixed-layout checks as described above. The legacy generator independently checks its original instruction signatures.

## Implemented fixes

`sync-buffer-min-size` changes `dNet::recvSyncBuf` so a received sync block shorter than the two-byte member mask returns before copying the mask or subtracting two from its length. It replaces an `addi` with `cmplwi r5, 2` and a constructor call with `blt` to the existing epilogue. The constructor only clears the mask's two bytes; the next copy overwrites both. 

`direct-item-mask-size` changes `dNet::recvDirectXferItemMask` to require exactly 32 received bytes before copying the item mask or setting the received flag. Its guard branches to the original epilogue on a size mismatch. The moved transfer accessor only writes `r3`, so the incoming data pointer remains in `r4`. This does not add the source branch's null-pointer check.

`direct-player-reply-min-size` rejects a direct player reply shorter than its fixed player data, Wii number, and Mii flag before the first copy. It replaces two calls whose return value was discarded and whose bodies only read the local member number. The optional Mii payload still needs its own length check; this is a partial fix.

`ds-save-second-copy` corrects two calls in `dDsPlayerData::selectSave` so the second DS save copy is checked for state and usability. This is a documented save-selection bug, separate from network security.

`halloween-shirt-check` changes the documented Halloween clothing check to read the shirt's item ID. The original reads the hat's item ID, even though the following item lookup uses the shirt.

`notice-add-min-size` checks the minimum bulletin board record length before copying it. This is a partial length guard, not a claim of equivalence to every upstream condition.

The upstream `BUGFIXES` code also documents framed block bounds, packet header validation, receive queue and staging buffers, other transfer lengths, sync unpack bounds, scene transition checks, and a cockroach-removal value check. Those source changes are behind a conditional flag in the decompilation and are absent from its matching original build. `block-frame-bounds` and `recv-header-bounds` remain source-level candidates; selecting either without reviewed binary evidence fails. The documented mail `&` to `&&` change has equivalent boolean behavior for its two side-effect-free comparisons and has no useful binary patch here.

Sources: [ACCF decompilation](https://github.com/ACreTeam/cf-decomp), especially `src/dol/game/d_net.cpp`, `src/dol/game/d_net_sync.inc`, and `include/game/game/d_net.hpp`. The per-version `config.yml` files provide clean DOL hashes, and `symbols.txt` provides function bounds.

## Legacy six-fix generator: requirements and usage

Python 3.10 or newer is sufficient for generation and tests. Put your own `main.dol` at the repository root or pass its path. The root `.gitignore` excludes `/main.dol`.

```sh
python security_patches/generate_patches.py --list
python security_patches/generate_patches.py --dol main.dol --dry-run
python security_patches/generate_patches.py --dol main.dol --format gecko --output security_patches/RUUE01_00.gecko.txt
python security_patches/generate_patches.py --dol main.dol --format gct --output security_patches/RUUE01.gct
python security_patches/generate_patches.py --dol main.dol --format riivolution --output security_patches/RUUE01_00.xml
python security_patches/generate_patches.py --dol main.dol --format manifest --output security_patches/patches.json
python -m unittest discover -s security_patches -p 'test_*.py'
```

`--dol` selects the input DOL. `--patch` selects one or more patch IDs; omission selects all available verified patches. `--format` selects `gecko`, `gct`, `riivolution`, or `manifest` (the default). `--output` writes the chosen format; text formats print to stdout when omitted. GCT requires `--output`. `--dry-run` validates and prints without writing; for GCT it prints hexadecimal bytes. `--list` lists source-level candidates. `--evidence` accepts an optional reviewed schema-1 JSON object with `revision`, `dol_sha1`, and `patches`; each patch has an `id`, optional `dependencies`, and a `writes` array of `address`, `original`, and `replacement` word arrays. Hex words use `0x` plus eight digits. A replacement branch can be `{"op":"b","target":"0x..."}` or `{"op":"bc","bo":12,"bi":0,"target":"0x..."}`. Evidence does not by itself establish semantic correctness or expand the advertised support matrix.

## Legacy six-fix output formats

The default plain Gecko text has 37 code lines across six patches. Conditional `20` codes check original words before `04` writes replace changed instructions. The GCT wraps the same codes in the standard binary header and terminator. The Riivolution XML restricts the disc ID to `RUUE01` and disc version to 0; its `<memory>` elements compare original instruction spans before replacing them. Place the XML under `/riivolution` on the SD/USB device and enable **ACCF security patches** in Riivolution. Use the text in a Gecko code editor, or place the GCT at `/codes/RUUE01.gct` with a Gecko-compatible loader. Do not load both formats at once. The loaders do not verify the full DOL SHA-1 at runtime; the generator's exact-file validation occurs when creating the files. [Gecko code types](https://wiigeckocodes.github.io/codetypedocumentation.html) and [Riivolution's patch format](https://riivolution.github.io/wiki/Patch_Format/) define these encodings.

The deterministic `accf-validated-dol-writes-v1` JSON contains the input SHA-1, revision or signature-match label, verification method, patch ID, original and replacement big-endian PowerPC words, runtime addresses, and DOL file offsets. The generator checks text-section bounds, original words, surrounding instructions, alignment, branch range and destination, dependencies, and overlapping writes. It never writes an executable.

The generated formats target the validated DOL instructions in memory. Check for conflicts with other patches before combining them. REL patches would require separate module identification and loading/relocation analysis.

## Legacy six-fix verification status and limits

The sync-buffer branch reaches the original epilogue at `0x800DF3D0`; the item-mask branch reaches its epilogue at `0x800DE550`. The constructor's clear routine, the item-mask accessor, original instructions, and displaced register uses were inspected. Local tests cover deterministic output, byte matching, signature fallback, rejection of unsupported files, overlap checks, branch encoding, Gecko/GCT bytes, and Riivolution XML structure. No Wii, Dolphin, multiplayer, Gecko loader, or Riivolution runtime testing has been performed, and no malformed traffic was sent. Most network `BUGFIXES` branches need larger coordinated control-flow or object-layout changes, and no verified executable allocation/injection mechanism exists in this generator; they remain unpatched. Other regions remain unsupported.

## Experimental full upstream BUGFIXES build

The six in-place binary patches are **not** the complete upstream fix set. For broader coverage, `security_patches/build_bugfixes.py` inventories conditional directives throughout `src`, `include`, `lib` and `asm`, and enables the upstream `BUGFIXES` macro in a separate local checkout. This avoids manually rewriting larger functions into undersized original instruction spans and lets the linker handle changed code and data layouts. This is an experimental build workflow, not a verified complete patch release.

Prerequisites: a local checkout of [cf-decomp](https://github.com/ACreTeam/cf-decomp), the project's compiler/build dependencies, and a clean USA Rev 0 game extraction (the original DOL and all 187 RELs) in `orig/RUUE01_00/sys/main.dol` and `orig/RUUE01_00/files/rels/`. Follow upstream's matching-build instructions and verify the original build before proceeding. The archive deliberately excludes your original executable; retain your local copy for the existing binary generator.

Example Windows commands, from this project directory (adjust paths):

```powershell
python security_patches/build_bugfixes.py audit --decomp C:/dev/cf-decomp --output bugfix_inventory.json
python security_patches/build_bugfixes.py prepare --decomp C:/dev/cf-decomp --work C:/dev/cf-decomp-bugfixes
python security_patches/build_bugfixes.py build --work C:/dev/cf-decomp-bugfixes
python security_patches/build_bugfixes.py package --work C:/dev/cf-decomp-bugfixes --output C:/dev/accf-full-bugfixes
```

The `prepare` command requires a new work directory outside the source checkout; it copies the checkout without its Git metadata and previous build outputs. Only that copy is changed. `build` configures the upstream non-matching build and invokes Ninja. `package` expects exactly one DOL and every original REL filename in the build output; use `--build-dir` if the upstream output layout differs. The output contains `riivolution/ACCF_BUGFIXES.xml`, `accf_bugfixes/main.dol`, `accf_bugfixes/rels/`, and a JSON inventory with file hashes. Dolphin's [Riivolution patcher](https://github.com/dolphin-emu/dolphin/blob/master/Source/Core/DiscIO/RiivolutionPatcher.cpp) recognizes `disc="main.dol"` as an executable replacement. The XML replaces the DOL and all rebuilt RELs as a set; don't mix it with the existing six memory patches or other executable-address-based codes. Wii hardware compatibility has not been verified.

The inventory counts conditional directives, not independent fixes. It includes file paths, line numbers and source hashes. The scanner is not a C preprocessor: it does not establish reachability under other macros, prove a source object is linked, or prove equivalence of the rebuilt executable. The non-matching build may introduce other upstream non-matching changes. Review the build log, map and linked objects against the inventory before claiming every upstream fix is present. The source checkout and original RELs were not included in the supplied archive, and cloning failed in the execution environment, so the real upstream build, its coverage and the resulting game behavior remain unverified. No full-fix DOL, Gecko code or Wiimmfi server patch is included in this archive. The existing binary patch files are retained unchanged.

# AI Disclaimer

AI assistance was used in R&D but was not the sole driver of this project.

## Extended executable patch set (USA Rev 0)

The `extended/` folder contains the compiled PowerPC patch, its full source generator (`security_patches/extended_patches.py`), a machine-readable instruction manifest, a Dolphin INI, raw Gecko codes, and a GCT. This revision adds 26 runtime hooks and three guarded instruction writes, retaining three previous fixes. It does not require building the decomp to try the generated codes.

Use the Gecko code as one unit in Dolphin (Properties > Gecko Codes > Add New Code; paste `extended/RUUE01_extended.gecko.txt`). Enable cheats. Do not combine the extended set with the earlier six-fix XML or Gecko code. The reference code targets RUUE01 revision 0, whose original DOL is identified by SHA-1 `c87967b9ac0a943ba04ac16d875f5f79b4c46516`. The archive does not contain the commercial DOL. Regenerate with `python security_patches/extended_patches.py --dol main.dol --output extended --clang clang --objcopy llvm-objcopy`.

Implemented: direct transfer bounds, town transfer offset tracking, packet and credit checks, record and extra stream length checks, block sender and payload validation, separate receive staging buffers, locked queue copy, sync entry bounds, scene channel bounds, play-sync index/type validation, cockroach checks, mail short circuit, DS save selection, Halloween shirt check and notice size checks.

Limitations: these are binary backports with differences from the upstream source implementation (notably early receive-stream validation rather than adding per-slot size fields; stricter rejection of unknown packet IDs). The original XML under `security_patches/` remains legacy-only. The new self-contained `riivolution/RUUE01_extended.xml` converts the same Gecko C2 bodies into native branches and writes a 3,256-byte payload at `0x80001820` through `0x800024D7`. This range does not overlap any section of the supplied vanilla DOL, but its availability and persistence at runtime have not been verified. Do not enable Gecko alongside the native XML. The new assembly was compiled and its hook addresses checked against the original DOL, but multiplayer runtime behavior and repository-wide BUGFIXES coverage are not verified. The exact upstream build remains the only intended source-wide approach. Test offline first and back up save data; do not rely on this as a fully validated security update.

### Regenerate extended files (optional)

From the extracted project root, with Python 3.10+, LLVM clang and llvm-objcopy on PATH, and your own clean USA Rev 0 `main.dol`:

```powershell
python security_patches/extended_patches.py --dol main.dol --output extended --clang clang --objcopy llvm-objcopy
python security_patches/export_extended_riivolution.py --manifest extended/extended_manifest.json --legacy extended/legacy.xml
python -m unittest discover -s security_patches -p 'test_*.py'
```

The second command requires only Python and the bundled extended manifest plus legacy XML; it does not require clang or a DOL. It generates the native Riivolution XML and its layout JSON. All 20 local tests passed with the supplied clean DOL present, including five native exporter tests covering exact hook/return branches, instruction guards, payload bounds, retained writes and reproducibility. DOL-dependent tests skip if you do not supply a clean DOL. Neither loader has been executed here, and exhaustive upstream BUGFIXES coverage remains unverified.
