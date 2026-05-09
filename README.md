# epass-pa

A Python tool for verifying the Passive Authentication trust chain in ICAO 9303 ePassports. You give it a raw EF.SOD dump and it works through the whole chain: parsing the CMS structure, checking data group hashes, verifying the SOD signature against the Document Signing Certificate, building the chain up to the CSCA, and optionally matching the CSCA against a local PKD store or checking the DSC against a CRL.

## Install

```
pip install -r requirements.txt
```

## Usage

Point it at an EF.SOD file and it will parse and verify the signature chain:

```
python epass_pa.py EF_SOD.bin
```

To also verify the data group hashes, pass the DG files:

```
python epass_pa.py EF_SOD.bin --dg DG1.bin --dg DG2.bin --dg DG15.bin
```

To check the CSCA against a trusted store, pass a PEM/DER file or a directory of CSCA certificates:

```
python epass_pa.py EF_SOD.bin --pkd /path/to/csca-certs/
```

To fetch and check the CRL for the DSC:

```
python epass_pa.py EF_SOD.bin --crl
```

For scripting, JSON output is available with `--json`. Exit code is 0 if everything passes, 1 if any check fails, 2 on a parse error.

## How it works

The tool parses the LDSSecurityObject out of the SignedData and, for each data group you supply, hashes the file and compares it against the signed value. It then re-encodes the signed attributes as a SET and verifies the CMS signature using the DSC public key, covering RSA PKCS1v15, RSA-PSS and ECDSA. The certificate chain is built from the certs embedded in the SignedData by matching issuer and subject names, and each link is signature-verified with its validity window checked. PKD matching is done by subject DN and public key bytes against a local store. CRL checking reads the distribution point URL from the DSC extension, fetches it, and looks up the serial number.

The `0x77` application tag is stripped automatically if present. PKD checking is always offline. CRL fetching connects to whatever URL is embedded in the certificate.
