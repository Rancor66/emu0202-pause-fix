# E-MU 0202 USB — experimental playback pause fix

This project investigates a system-wide playback stall on Windows with the E-MU 0202 USB interface. Audio could disappear and video could stop advancing after a pause. The patch changes how the x64 `emusba10.sys` driver handles pending playback buffers.

**Build from the original Creative driver** — the builder accepts the stock x64 6.0.1.1 Beta file directly. It produces the exact unsigned driver image used before local signing. Windows installation requires a separately signed package trusted by the target machine.

## Signed package for Windows x64

[Download E-MU 0202 USB 6.0.1.4 (ZIP)](https://github.com/Rancor66/emu0202-pause-fix/raw/main/E-MU-0202-USB-6.0.1.4-x64.zip)

This archive contains the nine files from the package tested on one E-MU 0202 USB. The driver and catalog use a local signing certificate. Windows on another computer may reject the package under its own driver signing policy. The archive includes Creative/E-MU components and is an unofficial build.

ZIP SHA-256 `585fa5f312e3e3264b909e4776b7a9dca334a08b3f2d24dcc5e05c8cd2de810d`

## Install on another PC

**Check kernel trust first.** This is a locally signed package for the E-MU 0202 USB on Windows x64. The test PC used an active [Custom Kernel Signers policy](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/custom-kernel-signers) with Secure Boot and memory integrity enabled. The ZIP contains the signed driver and catalog. Windows must already trust the signer for kernel drivers on the target PC. A valid file signature alone cannot establish that trust.

On a standard Windows 10 or 11 PC, expect this build to be rejected under the [Windows driver signing policy](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/kernel-mode-code-signing-policy--windows-vista-and-later-). If you cannot confirm that your PC authorizes this signer, stop here and keep your working driver. A Microsoft-signed build would be needed for general installation.

### 1. Check the archive and identify the device

Connect the E-MU 0202 USB. Open **Windows PowerShell as Administrator** in the directory containing the downloaded ZIP. Run each step in the same window. The script checks the archive and requires exactly one connected 0202 audio interface.

```powershell
$zip = '.\E-MU-0202-USB-6.0.1.4-x64.zip'
if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne
    '585fa5f312e3e3264b909e4776b7a9dca334a08b3f2d24dcc5e05c8cd2de810d') {
    throw 'ZIP checksum mismatch'
}
$device = @(Get-PnpDevice -PresentOnly -ErrorAction Stop |
    Where-Object InstanceId -like 'USB\VID_041E&PID_3F02&MI_00\*')
if ($device.Count -ne 1) { throw 'Connect exactly one E-MU 0202 USB' }
$id = $device[0].InstanceId
$oldInf = (Get-PnpDeviceProperty -InstanceId $id -KeyName DEVPKEY_Device_DriverInfPath).Data
$oldInf
```

Record the current INF name and driver version from **Device Manager → Sound, video and game controllers → E-MU 0202 USB → Properties → Driver**. If the device is new and has no current driver, keep the original Creative installer available for recovery.

### 2. Back up the current driver

If the current INF is named `oem<number>.inf`, export it to a new folder. For a built-in Windows driver, record its name and use Device Manager for rollback.

```powershell
if ($oldInf -match '^oem\d+\.inf$') {
    $backup = New-Item -ItemType Directory -Path ("E-MU-backup-" + (Get-Date -Format yyyyMMdd-HHmmss))
    pnputil.exe /export-driver $oldInf $backup.FullName
    if ($LASTEXITCODE -ne 0) { throw 'Backup failed. Stop before installation.' }
    $backup.FullName
}
```

### 3. Install the package

Close audio applications. Disconnect any other E-MU interfaces because PnPUtil can update every matching device. Extract the entire ZIP into a new folder and install its root INF.

```powershell
$folder = New-Item -ItemType Directory -Path '.\E-MU-6.0.1.4'
Expand-Archive -LiteralPath $zip -DestinationPath $folder.FullName -ErrorAction Stop
pnputil.exe /add-driver (Join-Path $folder.FullName 'emaud.inf') /install
```

Restart Windows if prompted. If Windows reports a signature error or Device Manager shows **Code 52**, stop and use the rollback steps below. Keep Secure Boot and memory integrity enabled. If Windows only adds the package to the driver store, check the selected version in Device Manager. [PnPUtil respects driver ranking](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/pnputil-command-syntax).

### 4. Verify playback and roll back if needed

Check **Driver Version** in Device Manager. It should read **6.0.1.4** and the device should report normal operation. Under **Settings → System → Sound**, select the E-MU output, play audio, pause for several seconds and resume. Repeat with a video.

To revert, open **Properties → Driver → Roll Back Driver** for the E-MU. If that button is unavailable, choose **Update driver → Browse my computer for drivers → Let me pick from a list of available drivers on my computer** and select the previously recorded version. For an exported package, use **Have Disk** and browse to its INF. Restart if prompted and verify the previous version and audio output.

## What changes

In the tested build, the state handler at RVA `0x2ff3c` calls a routine that deletes cloned AVStream stream pointers on entry to PAUSE. A pending render packet can lose its reference before playback resumes. The observed stall involved a discrepancy of 8,640 bytes, equivalent to three 10 ms packets at 48 kHz, stereo, 24-bit packed PCM. The exact fate of those three packets remains unconfirmed.

- At RVA `0x2ff90`, preserve the render queue across RUN → PAUSE and retain the existing capture cleanup.
- At RVA `0x30004`, redirect repeated PAUSE to the relocated state store.
- The existing cleanup on PAUSE → ACQUIRE remains in place.

## Build and verify

Use Python 3.12 and your own copy of `amd64/emusba10.sys` from the [Creative E-MU 0202 USB support page](https://support.creative.com/Products/ProductDetails.aspx?prodID=15186&prodName=E-MU+0202+USB). The tested input is the 64-bit 6.0.1.1 Beta driver dated 7 October 2010. Check the SHA-256 of the extracted SYS file. The previously modified 6.0.1.2 input is also supported.

For the stock image, `stock.py` rebuilds the PE layout with page-aligned sections, relocates code and metadata, adjusts pool allocation for NX and changes three mutex waits to non-alertable waits. The builder checks the aligned image against a known hash before applying the pause fix. It removes the obsolete signature, updates the PE checksum and verifies the final hash before creating a new file.

| Image | SHA-256 |
| --- | --- |
| Stock 6.0.1.1 Beta x64 input | `ded4b48d46a5d1243463318fb4dee1836f5bc08f34139239c92edd656d4b2c73` |
| Modified 6.0.1.2 input | `237ddc1c9dacefb75c95e0da0390ec10cca238bba58e0c0464f5572176fc7559` |
| Unsigned output | `c060433daf497d673ea627883e72115c381fbd46054d02e9b1c60ed9e92e30c2` |

```sh
python -m pip install -r requirements.txt
python patch.py /path/to/amd64/emusba10.sys candidate.sys
python verify_pause.py /path/to/amd64/emusba10.sys
```

Both inputs produced the same unsigned image and passed all 36 checks. The test compares the prepared image before the pause fix with the final image under Unicorn, using simulated AVStream calls. The 30 state sequences cover three load addresses, render and capture, and zero to four pending clones. Six additional checks compare the resumed copy of a 2,880-byte packet before and after the patch.

## Results on one E-MU 0202 USB

The locally signed package reported version 6.0.1.4 after reboot with Secure Boot and memory integrity enabled. On the 192 kHz shared-mode endpoint, six playback runs separated by five pauses of 1, 4, 8, 2 and 6 seconds all advanced the WASAPI clock by about 2.08 seconds per run. Kernel streaming continued during those pauses. The original 48 kHz driver-level transition still needs a controlled hardware test.

The owner reports no further audio dropouts since installation. This is a single-machine observation. The local signing setup was specific to that machine.
