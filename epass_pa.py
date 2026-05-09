import json
import sys
from pathlib import Path

import click
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.tree import Tree

from pa.chain import build_chain, verify_chain
from pa.crl import check_crl
from pa.hashcheck import verify_dg_hashes
from pa.pkd import check_pkd, load_csca_store
from pa.sigverify import verify_sod_signature
from pa.sod import parse_sod

console = Console()


def _status(ok: bool) -> str:
    return "[green]PASS[/]" if ok else "[red]FAIL[/]"


def _load_dg_files(paths: tuple) -> dict:
    result: dict[int, bytes] = {}
    for p in paths:
        path = Path(p)
        stem = path.stem.upper()
        if stem.startswith("EF.DG") and stem[5:].isdigit():
            num = int(stem[5:])
        elif stem.startswith("DG") and stem[2:].isdigit():
            num = int(stem[2:])
        else:
            try:
                num = int(stem)
            except ValueError:
                console.print(f"[yellow]Cannot determine DG number from {path.name}, skipping.[/]")
                continue
        result[num] = path.read_bytes()
    return result


def _print_report(hash_results, sig_result, chain_results, pkd_result, crl_result) -> None:
    console.print()
    console.rule("[bold]Passive Authentication[/]")
    console.print()

    if hash_results:
        t = Table(title="Data Group Hashes", box=box.ROUNDED, show_lines=False)
        t.add_column("DG", style="dim", width=6)
        t.add_column("Result", width=8)
        t.add_column("Expected", style="dim")
        t.add_column("Computed", style="dim")
        for r in hash_results:
            if r["match"] is None:
                t.add_row(f"DG{r['dg']}", "[yellow]MISSING[/]", "", "")
            else:
                t.add_row(
                    f"DG{r['dg']}",
                    _status(r["match"]),
                    r.get("expected", "")[:40],
                    r.get("computed", "")[:40],
                )
        console.print(t)
        console.print()
    else:
        console.print("[dim]No DG files supplied — hash check skipped.[/]\n")

    sig_ok = sig_result.get("sig_valid", False) and sig_result.get("digest_ok", False)
    console.print(Panel(
        f"Digest match:  {_status(sig_result.get('digest_ok', False))}\n"
        f"Signature:     {_status(sig_result.get('sig_valid', False))}\n"
        f"Sig algorithm: {sig_result.get('sig_algo', 'unknown')}\n"
        f"Hash:          {sig_result.get('digest_algo', 'unknown')}",
        title="SOD Signature",
        border_style="green" if sig_ok else "red",
    ))
    console.print()

    if chain_results:
        tree = Tree("[bold]Certificate Chain[/]")
        labels = {0: "DSC", len(chain_results) - 1: "CSCA"}
        for i, r in enumerate(chain_results):
            prefix = labels.get(i, f"CA[{i}]")
            tag = "[green]ok[/]" if r["ok"] else f"[red]{', '.join(r['issues'])}[/]"
            tree.add(f"[bold]{prefix}[/]  {r['subject']}  {tag}")
        console.print(tree)
        console.print()

    if pkd_result is not None:
        console.print(Panel(
            f"CSCA in PKD master list: {_status(pkd_result['found'])}",
            title="ICAO PKD",
            border_style="green" if pkd_result["found"] else "red",
        ))
        console.print()

    if crl_result is not None:
        if crl_result["checked"]:
            not_revoked = not crl_result.get("revoked", True)
            console.print(Panel(
                f"Source:  {crl_result['url']}\n"
                f"Revoked: {'No' if not_revoked else 'YES'}  {_status(not_revoked)}",
                title="CRL",
                border_style="green" if not_revoked else "red",
            ))
        else:
            console.print(Panel(
                crl_result.get("reason", "unknown"),
                title="CRL (skipped)",
                border_style="yellow",
            ))
        console.print()

    hash_ok = all(r["match"] for r in hash_results if r["match"] is not None) if hash_results else True
    overall = (
        hash_ok
        and sig_result.get("sig_valid", False)
        and sig_result.get("digest_ok", False)
        and all(r["ok"] for r in chain_results)
        and (pkd_result is None or pkd_result.get("found", True))
        and (crl_result is None or not crl_result.get("revoked", False))
    )
    colour = "green" if overall else "red"
    console.print(Panel(
        f"[bold {colour}]{'AUTHENTIC' if overall else 'VERIFICATION FAILED'}[/]",
        title="Verdict",
        border_style=colour,
    ))
    console.print()


def _print_json(hash_results, sig_result, chain_results, pkd_result, crl_result) -> None:
    def _serialise(obj):
        if hasattr(obj, "isoformat"):
            return obj.isoformat()
        if hasattr(obj, "rfc4514_string"):
            return obj.rfc4514_string()
        return obj

    output = {
        "dg_hashes": [{k: v for k, v in r.items()} for r in hash_results],
        "signature": {
            "digest_ok": sig_result.get("digest_ok"),
            "sig_valid": sig_result.get("sig_valid"),
            "sig_algo": sig_result.get("sig_algo"),
            "digest_algo": sig_result.get("digest_algo"),
        },
        "chain": [
            {
                "subject": r["subject"],
                "issuer": r["issuer"],
                "valid_from": _serialise(r["valid_from"]),
                "valid_to": _serialise(r["valid_to"]),
                "issues": r["issues"],
                "ok": r["ok"],
            }
            for r in chain_results
        ],
        "pkd": {k: v for k, v in pkd_result.items() if k != "trusted_cert"} if pkd_result else None,
        "crl": {k: _serialise(v) for k, v in (crl_result or {}).items()},
    }
    console.print_json(json.dumps(output))


@click.command(context_settings={"help_option_names": ["-h", "--help"]})
@click.argument("sod_file", type=click.Path(exists=True))
@click.option("--dg", "dg_files", multiple=True, metavar="FILE",
              help="Data group file (DG1.bin, DG2.bin, ...).")
@click.option("--pkd", "pkd_path", default=None, metavar="PATH",
              help="CSCA master list file or directory of CSCA certificates.")
@click.option("--crl", "do_crl", is_flag=True, default=False,
              help="Fetch and check CRL for the Document Signing Certificate.")
@click.option("--json", "as_json", is_flag=True, default=False,
              help="Output results as JSON.")
def main(sod_file, dg_files, pkd_path, do_crl, as_json):
    """Verify the Passive Authentication trust chain of an ePassport EF.SOD dump."""
    sod_data = Path(sod_file).read_bytes()

    try:
        sod = parse_sod(sod_data)
    except Exception as e:
        console.print(f"[red]EF.SOD parse error: {e}[/]")
        sys.exit(2)

    dg_map = _load_dg_files(dg_files)
    hash_results = verify_dg_hashes(sod["dg_hashes"], sod["hash_algo"], dg_map)

    try:
        sig_result = verify_sod_signature(sod["signed_data"], sod["certs"], sod["signer_info"])
    except Exception as e:
        sig_result = {"error": str(e), "sig_valid": False, "digest_ok": False,
                      "sig_algo": "unknown", "digest_algo": "unknown"}

    signing_cert = sig_result.get("cert") or (sod["certs"][0] if sod["certs"] else None)
    if signing_cert and sod["certs"]:
        chain = build_chain(signing_cert, sod["certs"])
        chain_results = verify_chain(chain)
    else:
        chain, chain_results = [], []

    pkd_result = None
    if pkd_path and chain:
        store = load_csca_store(pkd_path)
        pkd_result = check_pkd(chain[-1], store)

    crl_result = None
    if do_crl and len(chain) >= 2:
        crl_result = check_crl(chain[0], chain[1])

    if as_json:
        _print_json(hash_results, sig_result, chain_results, pkd_result, crl_result)
    else:
        _print_report(hash_results, sig_result, chain_results, pkd_result, crl_result)

    hash_ok = all(r["match"] for r in hash_results if r["match"] is not None) if hash_results else True
    all_ok = (
        hash_ok
        and sig_result.get("sig_valid", False)
        and sig_result.get("digest_ok", False)
        and all(r["ok"] for r in chain_results)
        and (pkd_result is None or pkd_result.get("found", True))
        and (crl_result is None or not crl_result.get("revoked", False))
    )
    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
