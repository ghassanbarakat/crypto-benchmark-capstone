# Research plots for benchmark results.

# Generates:
# 1) Runtime Comparison (grouped bar)
# 2) Ops/sec comparison
# 3) Energy per operation
# 4) Signature / ciphertext / key sizes
# 5) CPU utilization stability


from pathlib import Path
import json

import pandas as pd
import seaborn as sns
import matplotlib.pyplot as plt

# Adjust paths if needed (these assume you run from src/ and JSONs are in the same folder)
JSON_FILES = {
    "small": "results_small.json",
    "mixed": "results_mixed.json",
    "medium": "results_medium.json",
    "large": "results_large.json",
}

OUTPUT_DIR = Path("figures")
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

# operations to include in plots (skip keygen since it's measured differently)
CORE_OPS = ["encrypt", "decrypt", "sign", "verify", "encapsulate", "decapsulate"]

# Pretty names for algorithms (optional, but nicer in plots)
ALG_LABELS = {
    "aes": "AES-GCM",
    "rsa": "RSA-2048",
    "ecdsa": "ECDSA P-256",
    "kyber512": "Kyber-512",
    "kyber768": "Kyber-768",
    "kyber1024": "Kyber-1024",
    "dilithium2": "Dilithium-2",
    "dilithium3": "Dilithium-3",
    "dilithium5": "Dilithium-5",
    "sphincs": "SPHINCS+",
}

# Order datasets by actual size
DATASET_ORDER = ["small", "mixed", "medium", "large"]

# LOAD & NORMALIZE JSON RESULTS

def load_results(json_files):
    #  this will returns:
    # perf_df: per (dataset, algorithm, operation) performance metrics
    # size_df: per (dataset, algorithm) sizes (ciphertext, signature, key_sizes as dict)
    # key_df:  per (algorithm, key_component) key sizes flattened

    perf_rows = []
    size_rows = []

    for dataset, path in json_files.items():
        path_obj = Path(path)
        if not path_obj.exists():
            print(f"[WARN] JSON file not found for dataset '{dataset}': {path_obj}")
            continue

        with path_obj.open("r") as f:
            data = json.load(f)

        results = data.get("results", {})

        for alg, adata in results.items():
            # Sizes per algorithm
            size_row = {
                "dataset": dataset,
                "algorithm": alg,
                "ciphertext_size_bytes": adata.get("ciphertext_size_bytes"),
                "signature_size_bytes": adata.get("signature_size_bytes"),
                "key_sizes": adata.get("key_sizes"),  # dict, flattened later
            }
            size_rows.append(size_row)

            # Per-operation performance
            for op, odata in adata.items():
                if not isinstance(odata, dict) or "summary" not in odata:
                    continue

                summary = odata["summary"]
                # Most operations have these fields:
                elapsed_s = summary.get("elapsed_s", {}).get("mean")
                ops_per_sec = summary.get("ops_per_sec")
                energy_per_op_j = summary.get("energy_per_op_j")

                cpu_util = summary.get("cpu_util_percent")
                if isinstance(cpu_util, dict):
                    cpu_util_mean = cpu_util.get("mean")
                else:
                    cpu_util_mean = None

                perf_rows.append(
                    {
                        "dataset": dataset,
                        "algorithm": alg,
                        "operation": op,
                        "elapsed_s_mean": elapsed_s,
                        "ops_per_sec": ops_per_sec,
                        "energy_per_op_j": energy_per_op_j,
                        "cpu_util_percent_mean": cpu_util_mean,
                    }
                )

    perf_df = pd.DataFrame(perf_rows)
    size_df = pd.DataFrame(size_rows)

    # Flatten key_sizes dict into a key_df
    key_rows = []
    if "key_sizes" in size_df.columns:
        for _, row in size_df.dropna(subset=["key_sizes"]).iterrows():
            alg = row["algorithm"]
            dataset = row["dataset"]
            for comp, size in row["key_sizes"].items():
                key_rows.append(
                    {
                        "algorithm": alg,
                        "dataset": dataset,
                        "key_component": comp,  # e.g. public_bytes, secret_bytes, public_pem_bytes
                        "size_bytes": size,
                    }
                )
    key_df = pd.DataFrame(key_rows)

    # Add pretty labels & category ordering
    if not perf_df.empty:
        perf_df["dataset"] = pd.Categorical(perf_df["dataset"], DATASET_ORDER, ordered=True)
        perf_df["algorithm_label"] = perf_df["algorithm"].map(ALG_LABELS).fillna(perf_df["algorithm"])
    if not size_df.empty:
        size_df["dataset"] = pd.Categorical(size_df["dataset"], DATASET_ORDER, ordered=True)
        size_df["algorithm_label"] = size_df["algorithm"].map(ALG_LABELS).fillna(size_df["algorithm"])
    if not key_df.empty:
        key_df["dataset"] = pd.Categorical(key_df["dataset"], DATASET_ORDER, ordered=True)
        key_df["algorithm_label"] = key_df["algorithm"].map(ALG_LABELS).fillna(key_df["algorithm"])

    return perf_df, size_df, key_df


perf_df, size_df, key_df = load_results(JSON_FILES)

if perf_df.empty:
    raise SystemExit("No performance data found. Check JSON_FILES paths.")


# Runtime comparison (grouped bar)

def plot_runtime_comparison(perf_df, outdir):
    df = perf_df.copy()
    df = df[df["operation"].isin(CORE_OPS)]
    if df.empty:
        print("[WARN] No CORE_OPS found for runtime plot.")
        return

    # TODO: maybe add log scale option for when SPHINCS+ makes everything else tiny
    sns.set(style="whitegrid")
    for op in sorted(df["operation"].unique()):
        sub = df[df["operation"] == op].dropna(subset=["elapsed_s_mean"])
        if sub.empty:
            continue

        plt.figure(figsize=(10, 5))
        sns.barplot(
            data=sub,
            x="algorithm_label",
            y="elapsed_s_mean",
            hue="dataset"
        )
        plt.title(f"Runtime Comparison - {op}")
        plt.ylabel("Mean elapsed time (s)")
        plt.xlabel("Algorithm")
        plt.xticks(rotation=30, ha="right")
        plt.tight_layout()
        out_path = outdir / f"runtime_comparison_{op}.png"
        plt.savefig(out_path, dpi=300)
        plt.close()
        print(f"[+] Saved {out_path}")

# 2) OPS/SEC COMPARISON

def plot_ops_per_sec(perf_df, outdir):
    df = perf_df.copy()
    df = df[df["operation"].isin(CORE_OPS)]
    df = df.dropna(subset=["ops_per_sec"])
    if df.empty:
        print("[WARN] No ops_per_sec data found.")
        return

    sns.set(style="whitegrid")
    for op in sorted(df["operation"].unique()):
        sub = df[df["operation"] == op]
        if sub.empty:
            continue

        plt.figure(figsize=(10, 5))
        sns.barplot(
            data=sub,
            x="algorithm_label",
            y="ops_per_sec",
            hue="dataset"
        )
        plt.title(f"Ops/sec Comparison - {op}")
        plt.ylabel("Operations per second")
        plt.xlabel("Algorithm")
        plt.xticks(rotation=30, ha="right")
        plt.tight_layout()
        out_path = outdir / f"ops_per_sec_{op}.png"
        plt.savefig(out_path, dpi=300)
        plt.close()
        print(f"[+] Saved {out_path}")

# 3) ENERGY PER OPERATION

def plot_energy_per_op(perf_df, outdir):
    df = perf_df.copy()
    df = df[df["operation"].isin(CORE_OPS)]
    df = df.dropna(subset=["energy_per_op_j"])
    if df.empty:
        print("[WARN] No energy_per_op_j data found.")
        return

    sns.set(style="whitegrid")
    for op in sorted(df["operation"].unique()):
        sub = df[df["operation"] == op]
        if sub.empty:
            continue

        plt.figure(figsize=(10, 5))
        sns.barplot(
            data=sub,
            x="algorithm_label",
            y="energy_per_op_j",
            hue="dataset"
        )
        plt.title(f"Energy per Operation - {op}")
        plt.ylabel("Energy per operation (J)")
        plt.xlabel("Algorithm")
        plt.xticks(rotation=30, ha="right")
        plt.tight_layout()
        out_path = outdir / f"energy_per_op_{op}.png"
        plt.savefig(out_path, dpi=300)
        plt.close()
        print(f"[+] Saved {out_path}")

# 4) SIGNATURE / CIPHERTEXT / KEY SIZES

def plot_sizes(size_df, key_df, outdir):
    # Use only one dataset (e.g., "small") for sizes - they don't change with dataset
    base_dataset = "small"
    size_base = size_df[size_df["dataset"] == base_dataset].copy()
    if size_base.empty:
        # Fall back to any dataset
        size_base = size_df.copy()

    # a) Signature sizes
    sig_df = size_base.dropna(subset=["signature_size_bytes"])
    if not sig_df.empty:
        plt.figure(figsize=(8, 5))
        sns.barplot(
            data=sig_df,
            x="algorithm_label",
            y="signature_size_bytes"
        )
        plt.title("Signature Size per Algorithm")
        plt.ylabel("Signature size (bytes)")
        plt.xlabel("Algorithm")
        plt.xticks(rotation=30, ha="right")
        plt.tight_layout()
        out_path = outdir / "signature_sizes.png"
        plt.savefig(out_path, dpi=300)
        plt.close()
        print(f"[+] Saved {out_path}")

    # b) Ciphertext sizes
    ciphertext_df = size_base.dropna(subset=["ciphertext_size_bytes"])
    if not ciphertext_df.empty:
        plt.figure(figsize=(8, 5))
        sns.barplot(
            data=ciphertext_df,
            x="algorithm_label",
            y="ciphertext_size_bytes"
        )
        plt.title("Ciphertext Size per Algorithm")
        plt.ylabel("Ciphertext size (bytes)")
        plt.xlabel("Algorithm")
        plt.xticks(rotation=30, ha="right")
        plt.tight_layout()
        out_path = outdir / "ciphertext_sizes.png"
        plt.savefig(out_path, dpi=300)
        plt.close()
        print(f"[+] Saved {out_path}")

    # c) Key sizes - flatten each key component (public/secret/etc.)
    key_base = key_df[key_df["dataset"] == base_dataset].copy()
    if key_base.empty:
        key_base = key_df.copy()

    if not key_base.empty:
        plt.figure(figsize=(10, 6))
        sns.barplot(
            data=key_base,
            x="algorithm_label",
            y="size_bytes",
            hue="key_component"
        )
        plt.title("Key Component Sizes per Algorithm")
        plt.ylabel("Key size (bytes)")
        plt.xlabel("Algorithm")
        plt.xticks(rotation=30, ha="right")
        plt.legend(title="Key component")
        plt.tight_layout()
        out_path = outdir / "key_sizes.png"
        plt.savefig(out_path, dpi=300)
        plt.close()
        print(f"[+] Saved {out_path}")

# 5) CPU UTILIZATION STABILITY

def plot_cpu_util_stability(perf_df, outdir):
    df = perf_df.copy()
    df = df[df["operation"].isin(CORE_OPS)]
    df = df.dropna(subset=["cpu_util_percent_mean"])
    if df.empty:
        print("[WARN] No cpu_util_percent_mean data found.")
        return

    sns.set(style="whitegrid")

    # line plot shows trend better than bars here
    for op in sorted(df["operation"].unique()):
        sub = df[df["operation"] == op]
        if sub.empty:
            continue

        plt.figure(figsize=(9, 5))
        sns.lineplot(
            data=sub.sort_values("dataset"),
            x="dataset",
            y="cpu_util_percent_mean",
            hue="algorithm_label",
            marker="o"
        )
        plt.title(f"CPU Utilization Stability - {op}")
        plt.ylabel("Mean CPU utilization (%)")
        plt.xlabel("Dataset")
        plt.ylim(0, 110)
        plt.tight_layout()
        out_path = outdir / f"cpu_util_{op}.png"
        plt.savefig(out_path, dpi=300)
        plt.close()
        print(f"[+] Saved {out_path}")

# MAIN

def main():
    print("[*] Generating research plots into:", OUTPUT_DIR)
    plot_runtime_comparison(perf_df, OUTPUT_DIR)
    plot_ops_per_sec(perf_df, OUTPUT_DIR)
    plot_energy_per_op(perf_df, OUTPUT_DIR)
    plot_sizes(size_df, key_df, OUTPUT_DIR)
    plot_cpu_util_stability(perf_df, OUTPUT_DIR)
    print("[*] Done.")


if __name__ == "__main__":
    main()