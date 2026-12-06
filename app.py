#!/usr/bin/env python3
"""Streamlit front end for the firmware component identification pipeline.

    streamlit run app.py

Three views:
  Corpus      what was collected and extracted
  Image       per-image components, evidence and CVEs, with SBOM download
  Model       the evaluation results, including the protocol comparison
"""
from __future__ import annotations

import glob
import json
from collections import Counter
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent
REPORTS = ROOT / "results" / "reports"
SBOM = ROOT / "results" / "sbom"
FIGURES = ROOT / "results" / "figures"
EXTRACTED = ROOT / "data" / "firmware" / "extracted"
METADATA = ROOT / "data" / "firmware" / "metadata.json"
EVAL = REPORTS / "model_evaluation.json"

SKIP = {"model_evaluation.json", "scan_summary.json", "manual_evaluation.json"}

st.set_page_config(page_title="Firmware Component Identification",
                   page_icon="🔍", layout="wide")


@st.cache_data
def load_metadata() -> dict:
    if not METADATA.exists():
        return {}
    return {m["image_id"]: m for m in json.loads(METADATA.read_text())}


@st.cache_data
def load_scan_reports() -> dict:
    out = {}
    for p in sorted(REPORTS.glob("*.json")):
        if p.name in SKIP:
            continue
        try:
            d = json.loads(p.read_text())
        except json.JSONDecodeError:
            continue
        if "components" in d:
            out[d["image_id"]] = d
    return out


@st.cache_data
def load_extraction() -> dict:
    out = {}
    for p in sorted(EXTRACTED.glob("*.json")):
        d = json.loads(p.read_text())
        out[d["image_id"]] = d
    return out


@st.cache_data
def load_eval() -> dict:
    return json.loads(EVAL.read_text()) if EVAL.exists() else {}


def severity_label(score: float) -> str:
    if score >= 9:
        return "Critical"
    if score >= 7:
        return "High"
    if score >= 4:
        return "Medium"
    if score > 0:
        return "Low"
    return "None"


# --------------------------------------------------------------------------

meta = load_metadata()
reports = load_scan_reports()
extraction = load_extraction()
evaluation = load_eval()

st.sidebar.title("🔍 Firmware Components")
view = st.sidebar.radio("View", ["Corpus", "Image", "Model"])
st.sidebar.caption(f"{len(meta)} images collected\n\n"
                   f"{len(reports)} scanned")

# --------------------------------------------------------------------------
if view == "Corpus":
    st.title("Firmware corpus")

    total_bin = sum(d["stats"]["elf_files"] for d in extraction.values()
                    if d.get("status") == "ok")
    total_strip = sum(d["stats"]["stripped"] for d in extraction.values()
                      if d.get("status") == "ok")
    ok = sum(1 for d in extraction.values() if d.get("status") == "ok")

    c = st.columns(5)
    c[0].metric("Images", len(meta))
    c[1].metric("Extracted", f"{ok}/{len(extraction)}")
    c[2].metric("Binaries", f"{total_bin:,}")
    c[3].metric("Stripped",
                f"{100*total_strip/max(total_bin,1):.0f}%")
    c[4].metric("Size", f"{sum(m['size_bytes'] for m in meta.values())/1e6:.0f} MB")

    rows = []
    for image_id, m in meta.items():
        e = extraction.get(image_id, {})
        s = e.get("stats", {})
        rows.append({
            "image": image_id,
            "source": m.get("source"),
            "vendor": m.get("vendor"),
            "release": m.get("release"),
            "year": m.get("year"),
            "arch": m.get("architecture"),
            "MB": round(m["size_bytes"] / 1e6, 1),
            "binaries": s.get("elf_files", 0),
            "stripped": s.get("stripped", 0),
            "ground truth pkgs": len(e.get("opkg_packages", [])),
            "status": e.get("status", "-"),
        })
    df = pd.DataFrame(rows)

    left, right = st.columns(2)
    with left:
        st.subheader("By year")
        st.bar_chart(df.groupby("year").size(), height=240)
    with right:
        st.subheader("Binaries by architecture")
        arch = Counter()
        for d in extraction.values():
            for b in d.get("binaries", []):
                arch[b["arch"]] += 1
        st.bar_chart(pd.Series(arch).sort_values(ascending=False), height=240)

    st.subheader("Images")
    src = st.multiselect("source", sorted(df["source"].dropna().unique()),
                         default=list(df["source"].dropna().unique()))
    st.dataframe(df[df["source"].isin(src)], use_container_width=True,
                 hide_index=True)

# --------------------------------------------------------------------------
elif view == "Image":
    st.title("Image analysis")
    if not reports:
        st.warning("No scan results yet. Run `python -m src.report.scan`.")
        st.stop()

    image_id = st.selectbox("Firmware image", sorted(reports))
    rep = reports[image_id]
    m = rep.get("metadata", {})

    c = st.columns(5)
    c[0].metric("Binaries", rep["n_binaries"])
    c[1].metric("Stripped", rep["n_stripped"])
    c[2].metric("Components", rep["n_components"])
    c[3].metric("CVEs", rep.get("totals", {}).get("cves", 0))
    c[4].metric("Critical", rep.get("totals", {}).get("critical", 0))

    if m:
        st.caption(f"{m.get('vendor','')} {m.get('device','')} · "
                   f"release {m.get('release','')} · {m.get('year','')} · "
                   f"{m.get('architecture','')}")

    comps = pd.DataFrame(rep["components"])
    if comps.empty:
        st.info("No components identified.")
        st.stop()

    st.subheader("Identified components")
    st.caption("`banner` = version string read out of the binary. "
               "`classifier` = predicted; CVEs for those are looked up at "
               "branch granularity, since predicted exact releases are only "
               "about half right.")
    show = [c for c in ["library", "version", "branch", "method", "confidence",
                        "n_binaries", "cve_count", "max_cvss", "kev_count",
                        "cve_precision", "evidence"] if c in comps.columns]
    st.dataframe(comps[show], use_container_width=True, hide_index=True)

    vulnerable = comps[comps.get("max_cvss", pd.Series(dtype=float)) >= 7] \
        if "max_cvss" in comps.columns else pd.DataFrame()
    if not vulnerable.empty:
        st.subheader("⚠️ Components with high or critical CVEs")
        for _, r in vulnerable.sort_values("max_cvss", ascending=False).iterrows():
            kev = r.get("kev_count", 0)
            badge = " · 🔴 actively exploited" if kev else ""
            st.markdown(
                f"**{r['library']} {r['version'] or r.get('branch','')}** — "
                f"{int(r.get('cve_count',0))} CVEs, "
                f"max CVSS {r['max_cvss']:.1f} "
                f"({severity_label(r['max_cvss'])}){badge}")

    sbom_path = SBOM / f"{image_id}.cdx.json"
    if sbom_path.exists():
        st.download_button("Download CycloneDX SBOM",
                           sbom_path.read_text(),
                           file_name=sbom_path.name,
                           mime="application/json")

# --------------------------------------------------------------------------
else:
    st.title("Model evaluation")
    if not evaluation:
        st.warning("No evaluation yet. Run `python -m src.model.train`.")
        st.stop()

    lib = evaluation.get("library", {})
    protocols = lib.get("protocols", {})
    if protocols:
        st.subheader("Evaluation protocol matters")
        st.caption("The same model, scored three ways. Holding out whole "
                   "images looks rigorous but leaves most test binaries "
                   "byte-identical to a training binary.")
        rows = []
        for name, p in protocols.items():
            best = p["models"][p["best_model"]]
            rows.append({
                "split": name,
                "identical to a training binary": f"{p['leakage_identical_share']:.1%}",
                "accuracy": round(best["accuracy"], 4),
                "macro F1": round(best["macro_f1"], 4),
                "accuracy on stripped": round(best.get("stripped_accuracy", 0), 4),
                "best model": p["best_model"],
            })
        st.dataframe(pd.DataFrame(rows), use_container_width=True,
                     hide_index=True)

        primary = lib.get("primary_split", "build")
        p = protocols.get(primary, {})
        st.subheader(f"Models vs baselines ({primary} split)")
        rows = [{
            "model": "Layer A (regex banners)",
            "accuracy": round(p["baseline_layer_a"]["accuracy"], 4),
            "macro F1": round(p["baseline_layer_a"]["macro_f1"], 4),
            "notes": f"fires on {p['baseline_layer_a']['coverage']:.1%} of binaries",
        }, {
            "model": "majority class",
            "accuracy": round(p["majority_class"]["accuracy"], 4),
            "macro F1": round(p["majority_class"]["macro_f1"], 4),
            "notes": "predicts 'other' always",
        }]
        for n, mm in p["models"].items():
            rows.append({"model": n,
                         "accuracy": round(mm["accuracy"], 4),
                         "macro F1": round(mm["macro_f1"], 4),
                         "notes": f"{mm['fit_seconds']}s to fit"})
        st.dataframe(pd.DataFrame(rows), use_container_width=True,
                     hide_index=True)

    ver = evaluation.get("version", {}).get("per_component", {})
    if ver:
        st.subheader("Version identification")
        st.caption("Telling one patch release from the next is close to "
                   "hopeless from strings alone. The maintenance branch is "
                   "both achievable and the level CVE ranges are written at.")
        rows = [{
            "component": k,
            "versions": v["n_versions"],
            "exact release": round(v["accuracy"], 3),
            "branch": (round(v["branch_accuracy"], 3)
                       if v.get("branch_accuracy") is not None else None),
            "cross-architecture": (round(v["cross_arch_accuracy"], 3)
                                   if v.get("cross_arch_accuracy") is not None
                                   else None),
            "test binaries": v["n"],
        } for k, v in sorted(ver.items())]
        st.dataframe(pd.DataFrame(rows), use_container_width=True,
                     hide_index=True)

    figs = sorted(glob.glob(str(FIGURES / "*.png")))
    if figs:
        st.subheader("Figures")
        for f in figs:
            st.image(f, use_container_width=True)
