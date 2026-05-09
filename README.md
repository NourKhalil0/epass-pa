# epass-pa

Passive Authentication verifier for ICAO 9303 ePassports.

Parses an EF.SOD dump (CMS SignedData), verifies data group hashes, checks the SOD signature against the Document Signing Certificate, builds the certificate chain up to the Country Signing CA, and optionally validates the CSCA against an ICAO PKD master list and checks the DSC for revocation via CRL.

## Install

```
pip install -r requirements.txt
```

## Usage

```
python epass_pa.py EF_SOD.bin
```

Supply data group dumps to verify their hashes:

```
python epass_pa.py EF_SOD.bin --dg DG1.bin --dg DG2.bin --dg DG15.bin
```

Check the CSCA against a trusted store:

```
python epass_pa.py EF_SOD.bin --pkd /path/to/csca-certs/
```

`--pkd` accepts a single PEM/DER file or a directory. It will recurse for `.cer`, `.crt`, `.pem`, and `.der` files.

Fetch and check the CRL for the DSC:

```
python epass_pa.py EF_SOD.bin --crl
```

JSON output for scripting:

```
python epass_pa.py EF_SOD.bin --json
```

Exit code is `0` if all performed checks pass, `1` otherwise, `2` on parse error.

## What it checks

**Hash verification** — for each data group listed in the LDSSecurityObject, computes the hash of the supplied DG file and compares it with the signed value. Flags mismatches and reports missing files.

**SOD signature** — verifies the CMS SignerInfo over the signed attributes, and checks that the messageDigest attribute matches the hash of the LDSSecurityObject. Supports RSA/PKCS1v15, RSA-PSS, and ECDSA.

**Certificate chain** — builds the chain from the DSC up to the CSCA using the certificates embedded in the SignedData, verifies each signature and validity period.

**PKD check** — matches the CSCA by subject DN and public key against a local copy of the ICAO PKD master list.

**CRL** — downloads the CRL from the distribution point in the DSC and checks the serial number.

## Notes

EF.SOD files may optionally carry the application tag `0x77`; this is stripped automatically.

The tool does not communicate with ICAO online services. CRL fetching connects to the URL embedded in the certificate; PKD checking is always offline against a local store.
