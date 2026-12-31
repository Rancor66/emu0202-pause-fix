# E-MU 0202 USB — experimental playback pause fix

This project investigates a system-wide playback stall on Windows with the E-MU 0202 USB interface. Audio could disappear and video could stop advancing after a pause. The patch changes how the x64 `emusba10.sys` driver handles pending playback buffers.

**Build from the original Creative driver** — the builder accepts the stock x64 6.0.1.1 Beta file directly. It produces the exact unsigned driver image used before local signing. Windows installation requires a separately signed package trusted by the target machine.

## Signed package for Windows x64

[Download E-MU 0202 USB 6.0.1.4 (ZIP)](https://github.com/Rancor66/emu0202-pause-fix/raw/main/E-MU-0202-USB-6.0.1.4-x64.zip)

This archive contains the nine files from the package tested on one E-MU 0202 USB. The driver and catalog use a local signing certificate. Windows on another computer may reject the package under its own driver signing policy. The archive includes Creative/E-MU components and is an unofficial build.

ZIP SHA-256 `585fa5f312e3e3264b909e4776b7a9dca334a08b3f2d24dcc5e05c8cd2de810d`

## Install on another PC

**Check kernel trust first.** This is a locally signed package for the E-MU 0202 USB on Windows x64. The test PC used an active [Custom Kernel Signers policy](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/custom-kernel-signers) with Secure Boot and memory integrity enabled. The ZIP contains the signed driver and catalog. Windows must already trust the signer for kernel drivers on the target PC. A valid file signature alone cannot establish that trust.

On a standard Windows 10 or 11 PC, expect this build to be rejected under the [Windows driver signing policy](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/kernel-mode-code-signing-policy--windows-vista-and-later-). If the signer is not authorized, check the [CKS setup requirements](#custom-kernel-signers-with-secure-boot) before installing. A Microsoft-signed build would be needed for general installation.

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

## Custom Kernel Signers with Secure Boot

**For a PC you administer with its own Secure Boot signing authority.** This setup affects every kernel driver on the PC. A normal Windows administrator account and the E-MU ZIP alone are insufficient. The tested PC used a signed, enforced, kernel-only App Control policy with Secure Boot and memory integrity enabled.

### 1. Check whether the PC can use CKS

For this x64 package, [Microsoft requires](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/custom-kernel-signers) Windows 11 24H2 or later with the April 2026 non-security update or later, an edition other than Home, UEFI 2.3 or later and Secure Boot. Use elevated Windows PowerShell to check the edition, build, boot state and existing policies.

```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' |
    Select-Object EditionID, DisplayVersion, CurrentBuild, UBR
Confirm-SecureBootUEFI
CiTool.exe --list-policies --json
```

For a first deployment, plan a clean Windows installation and initial device setup. Microsoft also requires a [Windows reset after the policy reaches the EFI partition](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/custom-kernel-signers#step-8-reset-windows). A normal reboot alone is insufficient. An existing CKS deployment can receive a signed policy update without reinstalling Windows.

To keep Secure Boot enabled throughout, the platform owner must already control an authorized policy signing key or be able to authorize one through the existing Platform Key (PK). An OEM-managed PC with only factory keys normally lacks this capability. If you have neither, stop here. Ask the platform owner to provision the signing authority. Keep the existing Microsoft and OEM keys.

Before deployment, back up the system, save the BitLocker recovery key if applicable, and prepare a signed recovery policy with the same policy ID and a higher version. Retain the policy signing key securely. An invalid policy can block boot or storage drivers. [Microsoft's signed policy recovery and removal instructions](https://learn.microsoft.com/en-us/windows/security/threat-protection/windows-defender-application-control/disable-windows-defender-application-control-policies) apply separately from driver rollback.

### 2. Extract the public driver certificate

Download the ZIP above and verify its SHA-256. Run the following in a new working directory containing the ZIP. Both the driver and catalog must carry the same public certificate. The check hashes the DER certificate, which differs from the TBS hash used in the policy XML.

```powershell
$zip = '.\E-MU-0202-USB-6.0.1.4-x64.zip'
if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne
    '585fa5f312e3e3264b909e4776b7a9dca334a08b3f2d24dcc5e05c8cd2de810d') {
    throw 'Unexpected ZIP'
}
$package = New-Item -ItemType Directory -Path '.\E-MU-package'
Expand-Archive -LiteralPath $zip -DestinationPath $package.FullName -ErrorAction Stop
$expected = 'AEEE2D9D6B93E3CA3362896B60CDA98B20732B8071A8ACE25C5EB156B8EC5536'
$sha256 = [Security.Cryptography.SHA256]::Create()
try {
    foreach ($file in 'amd64\emusba10.sys', 'emaud64.cat') {
        $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $package.FullName $file)
        $cert = $signature.SignerCertificate
        if (!$cert -or $signature.Status -eq 'HashMismatch') { throw "Bad signature on $file" }
        $digest = [BitConverter]::ToString($sha256.ComputeHash($cert.RawData)).Replace('-', '')
        if ($digest -ne $expected) { throw "Unexpected signer on $file" }
    }
    [IO.File]::WriteAllBytes((Join-Path $package.FullName 'E-MU-driver.cer'), $cert.RawData)
} finally { $sha256.Dispose() }
```

The extracted certificate identifies the driver signer. It belongs in the kernel signing scenario. The separate policy signer must chain to the target PC's PK or Key Exchange Key (KEK). Never put the E-MU certificate in the firmware PK or KEK. No E-MU private key is needed.

### 3. Prepare the policy for the target PC

Use the [Microsoft CKS deployment guide](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/custom-kernel-signers#custom-kernel-signers-deployment) for firmware enrollment and policy preparation. For a new deployment with an owner-controlled PK, use the signed **append** procedure in steps 1–2 to authorize your policy signer through KEK. If the signer is already authorized, leave firmware keys alone.

For a new policy, start with `DefaultWindows_Enforced.xml` and merge reviewed rules for this machine's drivers, especially storage, chipset, USB, graphics and network. For an existing deployment, work from the owner's original policy XML and preserve its ID and update signers. An allow rule in another policy cannot override a block. The test PC used kernel hash rules for its existing third-party drivers. A different PC needs its own inventory.

In a copy of the prepared XML, use the ConfigCI module to add the E-MU signer. For a new policy, add the owner's public policy certificate as an update signer and assign a unique policy ID once. Keep the ID for future versions.

```powershell
$xml = '.\TargetPolicy.xml'
Add-SignerRule -FilePath $xml -CertificatePath '.\E-MU-package\E-MU-driver.cer' -Kernel
# New policy only, with the owner's certificate from the authorized PK/KEK chain
# Add-SignerRule -FilePath $xml -CertificatePath '.\PolicySigner.cer' -Update
# Set-CIPolicyIdInfo -FilePath $xml -ResetPolicyID -PolicyName 'E-MU kernel drivers'
```

Review the XML before signing. The E-MU signer must appear under the kernel scenario (value `131`) and the owner's policy signer under `UpdateSigners`. A kernel signer rule trusts other kernel drivers signed with that certificate too. For a new kernel-only policy, follow Microsoft step 4 to remove UMCI option 0 and scenario 12. Keep memory integrity enabled. Remove option 6 for the signed policy and start with audit option 3. Preserve existing controls on managed PCs.

### 4. Sign, deploy and verify

Use the owner's signing workstation and Windows SDK SignTool. For each policy version, use a fresh output directory and set the version higher than the previous one. The example uses an authorized policy certificate already available in the signing user's personal store. Replace the placeholder with its thumbprint.

```powershell
$policyId = ([xml](Get-Content -LiteralPath $xml -Raw)).SiPolicy.PolicyID
$signer = '<OWNER_POLICY_SIGNER_THUMBPRINT>'
ConvertFrom-CIPolicy -XmlFilePath $xml -BinaryFilePath '.\policy.bin'
signtool.exe sign /fd SHA256 /sha1 $signer /p7 . /p7co 1.3.6.1.4.1.311.79.1 /p7ce Embedded .\policy.bin
if ($LASTEXITCODE -ne 0) { throw 'Policy signing failed' }
Move-Item -LiteralPath '.\policy.bin.p7' -Destination ".\$policyId.cip"
```

Copy the signed CIP to the target PC and record its policy ID. After reviewing and [verifying the signed policy](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/deployment/use-signed-policies-to-protect-appcontrol-against-tampering), deploy the signed CIP through the owner's deployment process. On the target PC, CiTool can stage it on the EFI partition from elevated PowerShell.

```powershell
$policyId = '<POLICY_ID_WITH_BRACES>'
CiTool.exe --update-policy ".\$policyId.cip" --json
CiTool.exe --list-policies --json
```

Use the initial Windows reset described above for first-time activation. For updates, restart and verify the resulting policy. Check **Event Viewer → Applications and Services Logs → Microsoft → Windows → CodeIntegrity → Operational** for drivers that would be blocked. Resolve these before enforcement. Remove audit option 3, increment the version, sign again with the same authority and deploy the updated policy. Use the same ID for both stages.

After restart, verify Secure Boot, memory integrity and the policy ID. The enforced policy should report `IsSignedPolicy`, `IsAuthorized` and `IsEnforced` as true. Then follow [Install on another PC](#install-on-another-pc). Windows also checks the catalog when staging a driver package. If the publisher is rejected, have the platform administrator review [package signing and publisher trust](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/signature-categories-and-driver-installation). A CKS rule covers kernel loading. Avoid importing an unknown certificate as a system-wide root.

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
