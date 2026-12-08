# Aptio V UEFI Editor

A browser tool for editing AMI Aptio V BIOS images, as an alternative to AMIBCP that works with current BIOSes.

![](./images/showcase/1.png)
![](./images/showcase/2.png)

This project extends [BoringBoredom/UEFI-Editor](https://github.com/BoringBoredom/UEFI-Editor), which provides the setup menu editor and the original manual workflow. The additions turn it into a path from a BIOS image to a flashable, optionally signed package without UEFITool or IFRExtractor. It was developed against an AAEON HPC-ARSC COM-HPC module, so other boards may need adjustments.

## What it does

- Opens a full SPI image (`.bin`), a BIOS region (`.rom`) or a capsule (`.cap`) and shows the setup menus in readable form.
- Changes access levels, failsafe and optimal defaults, and suppression of setup items.
- Writes changed defaults to the setup data and to every `StdDefaults` NVRAM copy.
- Changes the BIOS version text on the main setup page and the SMBIOS BIOS version and date.
- Edits the Secure Boot PK, KEK, db and dbx lists.
- Builds a package with `.bin`, `.rom`, `.cap` and `History.txt`, signed or ready to be signed externally.
- Lists the firmware modules in the image and exports them one by one.

The original workflow with manually extracted files still works and is described [below](#manual-extraction-workflow).

## Requirements

- Node.js 22 or newer
- pnpm
- For some tests: `openssl` and `python3` on the path

## Build and run

```
pnpm install
pnpm dev
```

The dev server serves the app at `http://localhost:5173/UEFI-Editor/`. Other scripts:

```
pnpm build
pnpm lint
pnpm test
```

## Usage

Upload the BIOS file on the start page. The Setup, AMITSE and setup data modules are found and the IFR is decoded in the browser. Nothing is uploaded to a server.

Change settings as usual, then use the footer buttons:

- **Build BIOS package** opens the package dialog.
- **Firmware modules** opens the module browser.
- **data.json** and **UEFI files** keep the behaviour of the original tool.

### Package dialog

- **Version**: the setup page version text and the SMBIOS BIOS version and date. These strings have a fixed amount of room, so shorter text is padded.
- **Secure Boot keys**: PK, KEK, db and dbx are listed entry by entry. You can add DER or PEM certificates and `.esl` or `.auth` files, remove entries, or replace a list. A modified list needs a new PKCS#7 signature. Either upload an `.auth` file, or give the certificate and private key of the Platform Key to re-sign it in the browser.
- **Output**: the file name, a remark for `History.txt`, and the capsule flags.

The zip contains:

- `.bin`, the full SPI image
- `.rom`, the BIOS region
- `.cap`, the capsule (a 0x1000 byte header followed by the ROM)
- `History.txt`, in the AMI style: BIOS name, checksums, sign-on message, numbered changes and the remark

The ROM layout table in the capsule header is updated for the new volume layout.

### Capsule flags

The three flags defined by the UEFI specification can be set on the `.cap` header: `PERSIST_ACROSS_RESET` (0x10000, on by default), `POPULATE_SYSTEM_TABLE` (0x20000) and `INITIATE_RESET` (0x40000). The last two need persist. The flags are written only to the `.cap`, not to the header stored in the BIOS image.

The capsule uses AMI's capsule GUID and payload format, not an FMP capsule. Whether it can be applied from the running OS depends on the firmware. This image contains ESRT, FMP and capsule modules, but applying the `.cap` on hardware has not been tested.

### Signing

After building, the tool asks whether to sign.

- **Yes**: download `<name>_serial.bin` and sign it as a file with RSA-2048, SHA-256 and PKCS#1 v1.5, for example `openssl dgst -sha256 -sign key.pem -out serial.sig <name>_serial.bin`. Give the tool the raw signature (or a PKCS#7 without signed attributes) and the signer certificate or public key. The key can be left out if it is already in the loaded BIOS. The signature goes into the first signature block of the capsule header. The second block is kept as it is.
- **No**: the zip also contains `serial.bin`, `hash.bin`, `sign_bios.py`, `sign.ps1`, `sign.sh` and `SIGNING.txt`. The scripts sign the images in the folder later, with a key you hold.

`serial.bin` is the data of every ROM layout area flagged 0x200 (the capsule header area is excluded), followed by the layout table. For the sample V06JDM11, the tool rebuilds the `serial.bin` that AAEON supplied byte for byte, and the signature in that image verifies against it.

### Module browser

The module browser lists every firmware file with its name, GUID, type, size and sections. It can filter by name, GUID or type. Each module can be exported as its main data (for example the `.efi` image) or as the complete `.ffs` file. The whole list can be exported as CSV. Replacing modules is not implemented yet.

## Testing

```
pnpm test
```

The tests use the sample images in `Extractions/`, which are not part of the repository. Tests that need a missing image, `openssl` or `python3` are skipped. They cover the LZMA codec, the zip writer, IFR extraction, opening a BIOS, reproducing the customised defaults of V06JDM11, a full build, sign and reopen cycle, the serial.bin of V06JDM11, and the module list.

ESLint ignores `src/lib` and `tests`.

## Known limits

- Developed and tested against one board. Other Aptio V images may need fixes.
- The built images have not been flashed, and the `.cap` has not been applied on hardware.
- The download buttons of the package dialog and the module browser have not been exercised in a browser.
- Only RSA-2048 signatures are supported.

## Project layout

| Path | Contents |
| --- | --- |
| `src/components` | React UI: menu editor, upload, package dialog, module browser, footer |
| `src/lib` | Firmware parsing and building: volumes, LZMA, IFR, NVRAM defaults, Secure Boot, signing, packaging, worker |
| `tests` | Library tests |
| `IFR-Formatter` | Script from the original project |
| `images` | Screenshots for this README |

## Credits and licence

The setup menu editor and the manual workflow come from [BoringBoredom/UEFI-Editor](https://github.com/BoringBoredom/UEFI-Editor). I did not find a licence file in that repository when this README was written, so its reuse terms are the author's to state. Check with the author before publishing or redistributing this code, and keep this credit in place.

# Manual extraction workflow

## Prerequisites

- [UEFITool NE](https://github.com/LongSoft/UEFITool/releases) (press `Show all assets`)
- [UEFITool 0.28.0](https://github.com/LongSoft/UEFITool/releases/tag/0.28.0) ([why?](https://github.com/LongSoft/UEFITool#known-issues))
- [IFRExtractor-RS](https://github.com/LongSoft/IFRExtractor-RS/releases)
- This editor, running locally (see [Build and run](#build-and-run))

## Extracting the necessary files

- Drag and drop the BIOS file into `UEFITool NE`.
- Search (`CTRL + F`) for a known setting.

  ![](./images/extraction/1.png)

- Double-click the reference to `Setup/PE32 image section` at the bottom.

  ![](./images/extraction/2.png)

- Extract `PE32 image section` `as is`.

  ![](./images/extraction/3.png)

- Move `ifrextractor.exe` to the current folder, open the CLI inside and convert the `.sct` file you just extracted.

  ```
  ifrextractor.exe "Section_PE32_image_Setup_Setup.sct" verbose
  ```

  ![](./images/extraction/4.png)

- Scroll down inside the currently expanded section and find `AMITSE` and `setupdata` (sometimes both required files are under `AMITSE`). Extract `PE32 image section` `as is` and `setupdata` as `body`.

  ![](./images/extraction/5.png)
  ![](./images/extraction/6.png)

- Upload the 4 files to the `UEFI Editor` page.

  ![](./images/extraction/7.png)

## Using the UEFI Editor GUI

- ### Navigation
  - Dotted underlined text has references to Forms and can be clicked.
- ### Menu

  - You can change the target Form of top-level references here. This is useful for UEFIs that have a custom `Advanced` Form.

    ![](./images/usage/1.png)
    ![](./images/usage/2.jpg)

  - E.g. on MSI boards, you can replace `OC Profiles` with `Advanced` (child of `Setup`) to gain access to a lot of Forms that are otherwise inaccessible due to missing references while still retaining access to `OC Profiles`. Press `ESC` after selecting `OC Profiles` to access `Setup`.

- ### Item visibility control

  - Make sure the parent forms are visible when targeting a setting. Use the top-right navigation to travel upwards.
  - If one method doesn't work, try the other one. Using both at the same time can cause issues. It varies from UEFI to UEFI. Try modifying `Access Level` first.
  - #### Suppress If

    - A `Suppress If` opcode hides nested items if the condition is true. The presence of a `Suppress If` opcode doesn't always mean the condition is true. However, if it is, you can remove the suppression by unchecking the offset.

      ![](./images/usage/3.png)

  - #### Access level

    - Another method of controlling item visibility is changing the access level. `05` usually works. A different value does not necessarily mean it's hidden. [Here is a forum post by Lost_N_BIOS with possible access level values](https://winraid.level1techs.com/t/request-maximus-xi-hero-unlock-amibcp/33743/4) (`CTRL + F` `05/Yes`).

      ![](./images/usage/4.png)

## Inserting modified files

- Press the `UEFI Files` download button to download the modified files and the change log.
- To find the correct sections in `UEFITool 0.28.0` you can search for `File GUID`s you copy from `UEFITool NE`.
- Replace files the same way you extracted them: `Extract as is` -> `Replace as is` and `Extract body` -> `Replace body`

  Example for `Setup/PE32 image section`:

  `UEFITool NE`:

  ![](./images/insertion/1.png)

  `UEFITool 0.28.0`:

  ![](./images/insertion/2.png)
  ![](./images/insertion/3.png)

- Save the modifications.

  ![](./images/insertion/4.png)

---

The section below is unrelated to the above tool.

---

# How to change hidden settings without flashing a modded BIOS

## Preparation

Download [datasone's modded shell](https://github.com/datasone/grub-mod-setup_var/releases) and rename it to `BOOTX64.EFI`.

Format a USB drive as `FAT32` and move `BOOTX64.EFI` to `USB:\EFI\BOOT\` (create the folders `EFI` and `BOOT` manually). The final path of the shell will be `USB:\EFI\BOOT\BOOTX64.EFI`.

Download your **_current_** BIOS version from the motherboard vendor's site. The structure changes across different versions, so make sure you have the **_same_** BIOS.

Follow [these instructions](#extracting-the-necessary-files) until and including the conversion with `ifrextractor.exe`. If there are two `Setup` sections, use the one that has matching offsets (change settings in BIOS and read values with datasone's shell to confirm).

Optionally, download [IFR-Formatter.js](https://raw.githubusercontent.com/BoringBoredom/UEFI-Editor/master/IFR-Formatter/IFR-Formatter.js) (right-click and `Save link as...`) and [node.exe](https://nodejs.org/dist/latest/win-x64/node.exe). Place them in the same folder as the IFR Extractor output and execute `node IFR-Formatter.js yourIfrExtractorOutput.txt` in the CLI.

Disable `Secure Boot` and `CSM` and boot from the USB drive in UEFI mode.

## Example

### IFR Extractor output

```
OneOf Prompt: "Intel C-State", Help: "[...]", QuestionFlags: [...], QuestionId: [...], VarStoreId: 0x2, VarOffset: 0x14, Flags: [...], Size: 8, Min: [...], Max: [...], Step: [...] { [...] }
	OneOfOption Option: "Auto" Value: 2, Default, MfgDefault { [...] }
	OneOfOption Option: "Enabled" Value: 1 { [...] }
	OneOfOption Option: "Disabled" Value: 0 { [...] }
End  { 29 02 }
```

`Size` is a decimal in bits. Convert it to a hexadecimal in bytes.  
`Value` is a decimal. Convert it to a hexadecimal.

Search for the `VarStoreId` to find the `VarStoreName`.

```
VarStore Guid: [...], VarStoreId: 0x2, Size: [...], Name: "CpuSetup" { [...] }
```

### IFR-Formatter.js output

```
Intel C-State | VarStore: CpuSetup | VarOffset: 0x14 | Size: 0x1
    Auto: 0x2
    Enabled: 0x1
    Disabled: 0x0
```

### [Syntax](https://github.com/datasone/grub-mod-setup_var#setup_var_cv) (READ THIS)

#### Writing

```
setup_var_cv VarStoreName VarOffset Size Value
```

```
setup_var_cv CpuSetup 0x14 0x1 0x0
```

#### Reading

```
setup_var_cv VarStoreName VarOffset Size
```

```
setup_var_cv CpuSetup 0x14 0x1
```

### Miscellaneous

To exit and reboot, type:

```
reboot
```

---

Workarounds for various issues (e.g. multiple `Setup` `VarStores`): [legacy commands](https://github.com/datasone/grub-mod-setup_var#legacy-commands)

---

If something unexpected happens, force shutdown and reset CMOS.
