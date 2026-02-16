# References:
# - cryptography docs: https://cryptography.io/en/latest/
# - liboqs-python: https://github.com/open-quantum-safe/liboqs-python
# - psutil docs: https://psutil.readthedocs.io/


import hashlib
import json
import os
import platform
import random
import time
import uuid
from datetime import datetime
from statistics import mean, pstdev

import psutil
from cryptography import __version__ as cryptography_version

from algorithms import *

# CONFIG - change these to control what gets benchmarked

CONFIG = {
    # which algorithms to run (comment out ones you want to skip)
    "algorithms": [
        "aes",
        "rsa",
        "ecdsa",
        "kyber512",
        "kyber768", 
        "kyber1024",
        "dilithium2",
        "dilithium3",
        "dilithium5",
        "sphincs",  # warning: this one is slow!
    ],
    
    "iterations": 300,
    
    # datasets to run through (for run_all_datasets)
    "datasets": ["small", "medium", "mixed", "large"],
    
    # if dataset not found, generate random data of this size
    "fallback_size_mb": 1.0,
    
    # random seed for reproducibility (less the number, more likely to have a true random)
    "seed": 42,
}

# TODO: add option to skip slow algorithms automatically
# TODO: maybe add warmup iterations to reduce variance?

MB = 1024 * 1024
# rough estimate of CPU power for energy calculation
# this is a simplification real measurement would need actual hardware sensors
# 20W is roughly what my mac CPU uses under load (looked this up)
CPU_POWER_WATTS = 20.0


# MEASUREMENT HELPERS

def measure_operation(func, *args, **kwargs):
    # Run a function and measure performance metrics.
    # Returns dict with timing, memory, energy estimates
    proc = psutil.Process()
    mem_before = proc.memory_info().rss
    
    start_wall = time.perf_counter()
    start_cpu = time.process_time()
    
    result = func(*args, **kwargs)
    
    end_cpu = time.process_time()
    end_wall = time.perf_counter()
    mem_after = proc.memory_info().rss
    
    elapsed = end_wall - start_wall
    cpu_time = end_cpu - start_cpu
    mem_delta = (mem_after - mem_before) / MB
    
    # energy = power * time (very rough estimate)
    energy = cpu_time * CPU_POWER_WATTS
    
    # cpu utilization percentage
    cpu_util = (cpu_time / elapsed * 100) if elapsed > 0 else 0
    
    return {
        "elapsed_s": elapsed,
        "cpu_time_s": cpu_time,
        "rss_mb": mem_delta,
        "energy_j": energy,
        "cpu_util_percent": cpu_util,
        "result": result,
    }

def compute_stats(values):
    """Basic statistics for a list of numbers."""
    if not values:
        return {"mean": 0.0, "stdev": 0.0, "min": 0.0, "max": 0.0}
    
    return {
        "mean": float(mean(values)),
        "stdev": float(pstdev(values)) if len(values) > 1 else 0.0,
        "min": float(min(values)),
        "max": float(max(values)),
    }

def build_op_result(elapsed_list, cpu_list, rss_list, energy_list, util_list, size_mb=None):

    # this will build the result dict for an operation with summary stats and raw samples
    
    summary = {
        "elapsed_s": compute_stats(elapsed_list),
        "cpu_time_s": compute_stats(cpu_list),
        "rss_mb": compute_stats(rss_list),
        "energy_j": compute_stats(energy_list),
        "cpu_util_percent": compute_stats(util_list),
    }
    
    # operations per second
    if summary["elapsed_s"]["mean"] > 0:
        summary["ops_per_sec"] = 1.0 / summary["elapsed_s"]["mean"]
    else:
        summary["ops_per_sec"] = 0.0
    
    summary["energy_per_op_j"] = summary["energy_j"]["mean"]
    
    # throughput only makes sense for data encryption (not signatures)
    if size_mb and size_mb > 0:
        throughputs = []
        for t in elapsed_list:
            if t > 0:
                throughputs.append(size_mb / t)
            else:
                throughputs.append(0)
        summary["throughput_mb_s"] = compute_stats(throughputs)
        summary["energy_per_mb_j"] = summary["energy_j"]["mean"] / size_mb
    
    samples = {
        "elapsed_s": elapsed_list,
        "cpu_time_s": cpu_list,
    }
    
    return {"summary": summary, "samples": samples}

# DATASET LOADING

def get_dataset_path(name):
    # to map dataset names to actual file paths
    base = os.path.join(os.path.dirname(__file__), "datasets")
    
    # these are the datasets I have in my datasets/ folder
    paths = {
        "small": os.path.join(base, "emails.csv"),
        "medium": os.path.join(base, "creditcard.csv"),
        "large": os.path.join(base, "edstats-csv-zip-32-mb-", "EdStatsData.csv"),
        "mixed": os.path.join(base, "data"),
        "big": os.path.join(base, "big_random.bin"),
    }
    
    return paths.get(name.lower(), name)  # return as-is if not a known name

def load_dataset(name):
    # load test data for a given dataset name. Returns (bytes, metadata)
    path = get_dataset_path(name)
    
    if os.path.isdir(path):
        # mixed dataset - concatenate all files in directory
        print(f"  Loading directory: {path}")
        chunks = []
        for root, _, files in os.walk(path):
            for f in files:
                with open(os.path.join(root, f), "rb") as fp:
                    chunks.append(fp.read())
        data = b"".join(chunks)
        source = "dataset"
    elif os.path.isfile(path):
        print(f"  Loading file: {path}")
        with open(path, "rb") as f:
            data = f.read()
        source = "dataset"
    else:
        # fallback to random bytes
        print(f"  Dataset '{name}' not found, using {CONFIG['fallback_size_mb']}MB random data")
        size = int(CONFIG["fallback_size_mb"] * MB)
        
        if CONFIG["seed"] is not None:
            rng = random.Random(CONFIG["seed"])
            data = rng.randbytes(size)
        else:
            data = os.urandom(size)
        
        source = "random"
        path = ""
    
    data_hash = hashlib.sha256(data).hexdigest()
    size_mb = len(data) / MB
    
    print(f"  Size: {size_mb:.2f} MB")
    
    return data, {
        "bytes": len(data),
        "size_mb": float(size_mb),
        "source": source,
        "file": path,
        "dataset": name,
        "dataset_files": [],
        "sha256": data_hash,
        "seed": CONFIG["seed"] if source == "random" else None,
    }


# SYSTEM INFO (for reproducibility)

def get_system_info(dataset_name, payload_meta):
    # to collect system information for the results file
    
    oqs_ver = None
    if pqc_available():
        try:
            import oqs
            oqs_ver = getattr(oqs, "__version__", "unknown")
        except:
            oqs_ver = "unknown"
    
    return {
        "run_id": str(uuid.uuid4()),
        "timestamp_utc": datetime.utcnow().isoformat() + "Z",
        "host": {
            "hostname": platform.node(),
            "platform": platform.platform(),
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python_version": platform.python_version(),
        },
        "hardware": {
            "cpu_count_logical": psutil.cpu_count(logical=True),
            "cpu_count_physical": psutil.cpu_count(logical=False),
            "total_ram_gb": round(psutil.virtual_memory().total / (1024**3), 1),
        },
        "libraries": {
            "cryptography": cryptography_version,
            "oqs": oqs_ver,
            "psutil": psutil.__version__,
        },
        "pqc_available": pqc_available(),
        "params": {
            "iters": CONFIG["iterations"],
            "algs": ",".join(CONFIG["algorithms"]),
            "dataset": dataset_name,
            "file": "",
            "size_mb": payload_meta["size_mb"],
            "seed": CONFIG["seed"],
        },
        "payload": payload_meta,
    }


# BENCHMARKS
# Each benchmark returns (avg_time, results_dict) so we can print a summary

def bench_aes(data, iters):
    # Benchmark AES-256-GCM encryption and decryption
    size_mb = len(data) / MB
    key = aes_generate_key(32)  # 256-bit key
    
    enc_elapsed, enc_cpu, enc_rss, enc_energy, enc_util = [], [], [], [], []
    dec_elapsed, dec_cpu, dec_rss, dec_energy, dec_util = [], [], [], [], []
    
    ct_size = None
    
    for _ in range(iters):
        # encrypt
        m = measure_operation(aes_encrypt, data, key)
        nonce, ct = m["result"]
        
        if ct_size is None:
            ct_size = len(ct)
        
        enc_elapsed.append(m["elapsed_s"])
        enc_cpu.append(m["cpu_time_s"])
        enc_rss.append(m["rss_mb"])
        enc_energy.append(m["energy_j"])
        enc_util.append(m["cpu_util_percent"])
        
        # decrypt
        m = measure_operation(aes_decrypt, key, nonce, ct)
        
        dec_elapsed.append(m["elapsed_s"])
        dec_cpu.append(m["cpu_time_s"])
        dec_rss.append(m["rss_mb"])
        dec_energy.append(m["energy_j"])
        dec_util.append(m["cpu_util_percent"])
    
    avg_time = mean(enc_elapsed)
    
    return avg_time, {
        "key_bytes": len(key),
        "ciphertext_size_bytes": ct_size,
        "encrypt": build_op_result(enc_elapsed, enc_cpu, enc_rss, enc_energy, enc_util, size_mb),
        "decrypt": build_op_result(dec_elapsed, dec_cpu, dec_rss, dec_energy, dec_util, size_mb),
    }


def bench_rsa(data, iters, bits=2048):
    # Benchmark RSA-2048 encryption/decryption and signing/verification
    kg = measure_operation(rsa_generate_keypair, bits)
    priv = kg["result"]
    priv_pem = rsa_export_private_pem(priv)
    pub_pem = rsa_export_public_pem(priv)
    
    # RSA can only encrypt small data - learned this the hard way!
    # max for 2048-bit with OAEP-SHA256 is about 190 bytes
    msg = hashlib.sha256(data).digest()
    
    enc_elapsed, enc_cpu, enc_rss, enc_energy, enc_util = [], [], [], [], []
    dec_elapsed, dec_cpu, dec_rss, dec_energy, dec_util = [], [], [], [], []
    sig_elapsed, sig_cpu, sig_rss, sig_energy, sig_util = [], [], [], [], []
    ver_elapsed, ver_cpu, ver_rss, ver_energy, ver_util = [], [], [], [], []
    
    ct_size = None
    sig_size = None
    
    for _ in range(iters):
        # encrypt
        m = measure_operation(rsa_encrypt, pub_pem, msg)
        ct = m["result"]
        if ct_size is None:
            ct_size = len(ct)
        
        enc_elapsed.append(m["elapsed_s"])
        enc_cpu.append(m["cpu_time_s"])
        enc_rss.append(m["rss_mb"])
        enc_energy.append(m["energy_j"])
        enc_util.append(m["cpu_util_percent"])
        
        # decrypt
        m = measure_operation(rsa_decrypt, priv_pem, ct)
        
        dec_elapsed.append(m["elapsed_s"])
        dec_cpu.append(m["cpu_time_s"])
        dec_rss.append(m["rss_mb"])
        dec_energy.append(m["energy_j"])
        dec_util.append(m["cpu_util_percent"])
        
        # sign
        m = measure_operation(rsa_sign, priv_pem, msg)
        sig = m["result"]
        if sig_size is None:
            sig_size = len(sig)
        
        sig_elapsed.append(m["elapsed_s"])
        sig_cpu.append(m["cpu_time_s"])
        sig_rss.append(m["rss_mb"])
        sig_energy.append(m["energy_j"])
        sig_util.append(m["cpu_util_percent"])
        
        # verify
        m = measure_operation(rsa_verify, pub_pem, msg, sig)
        
        ver_elapsed.append(m["elapsed_s"])
        ver_cpu.append(m["cpu_time_s"])
        ver_rss.append(m["rss_mb"])
        ver_energy.append(m["energy_j"])
        ver_util.append(m["cpu_util_percent"])
    
    # average of encrypt and sign times for summary
    avg_time = mean(enc_elapsed + sig_elapsed) / 2
    
    return avg_time, {
        "key_bits": bits,
        "key_sizes": {
            "private_pem_bytes": len(priv_pem),
            "public_pem_bytes": len(pub_pem),
        },
        "ciphertext_size_bytes": ct_size,
        "signature_size_bytes": sig_size,
        "keygen": {
            "elapsed_s": kg["elapsed_s"],
            "cpu_time_s": kg["cpu_time_s"],
            "rss_mb": kg["rss_mb"],
            "energy_j": kg["energy_j"],
            "cpu_util_percent": kg["cpu_util_percent"],
        },
        "encrypt": build_op_result(enc_elapsed, enc_cpu, enc_rss, enc_energy, enc_util),
        "decrypt": build_op_result(dec_elapsed, dec_cpu, dec_rss, dec_energy, dec_util),
        "sign": build_op_result(sig_elapsed, sig_cpu, sig_rss, sig_energy, sig_util),
        "verify": build_op_result(ver_elapsed, ver_cpu, ver_rss, ver_energy, ver_util),
    }


def bench_ecdsa(data, iters):
    # ECDSA P-256 signing and verification benchmark
    kg = measure_operation(ecdsa_generate_keypair)
    priv = kg["result"]
    priv_pem = ecdsa_export_private_pem(priv)
    pub_pem = ecdsa_export_public_pem(priv)
    
    msg = hashlib.sha256(data).digest()
    
    # using slightly different names here because I keep confusing 
    # sign vs sig when debugging
    sign_times, sign_cpu, sign_mem, sign_energy, sign_util = [], [], [], [], []
    verify_times, verify_cpu, verify_mem, verify_energy, verify_util = [], [], [], [], []
    
    sig_size = None
    
    for _ in range(iters):
        # sign
        m = measure_operation(ecdsa_sign, priv_pem, msg)
        signature = m["result"]
        if sig_size is None:
            sig_size = len(signature)
        
        sign_times.append(m["elapsed_s"])
        sign_cpu.append(m["cpu_time_s"])
        sign_mem.append(m["rss_mb"])
        sign_energy.append(m["energy_j"])
        sign_util.append(m["cpu_util_percent"])
        
        # verify
        m = measure_operation(ecdsa_verify, pub_pem, msg, signature)
        
        verify_times.append(m["elapsed_s"])
        verify_cpu.append(m["cpu_time_s"])
        verify_mem.append(m["rss_mb"])
        verify_energy.append(m["energy_j"])
        verify_util.append(m["cpu_util_percent"])
    
    avg_time = mean(sign_times)
    
    return avg_time, {
        "curve": "P-256",
        "key_sizes": {
            "private_pem_bytes": len(priv_pem),
            "public_pem_bytes": len(pub_pem),
        },
        "signature_size_bytes": sig_size,
        "keygen": {
            "elapsed_s": kg["elapsed_s"],
            "cpu_time_s": kg["cpu_time_s"],
            "rss_mb": kg["rss_mb"],
            "energy_j": kg["energy_j"],
            "cpu_util_percent": kg["cpu_util_percent"],
        },
        "sign": build_op_result(sign_times, sign_cpu, sign_mem, sign_energy, sign_util),
        "verify": build_op_result(verify_times, verify_cpu, verify_mem, verify_energy, verify_util),
    }


def bench_kyber(iters, variant="Kyber768"):
    # Kyber KEM benchmark. Kyber512/768/1024 all use same API, but different security levels

    if not pqc_available():
        return 0, {"error": "PQC not available (liboqs missing)."}
    
    kg = measure_operation(pqc_kem_keypair, variant)
    pk, sk = kg["result"]
    
    enc_elapsed, enc_cpu, enc_rss, enc_energy, enc_util = [], [], [], [], []
    dec_elapsed, dec_cpu, dec_rss, dec_energy, dec_util = [], [], [], [], []
    
    ct_size = None
    
    for _ in range(iters):
        # encapsulate (sender side)
        m = measure_operation(pqc_kem_encapsulate, pk, variant)
        ct, ss = m["result"]
        if ct_size is None:
            ct_size = len(ct)
        
        enc_elapsed.append(m["elapsed_s"])
        enc_cpu.append(m["cpu_time_s"])
        enc_rss.append(m["rss_mb"])
        enc_energy.append(m["energy_j"])
        enc_util.append(m["cpu_util_percent"])
        
        # decapsulate (receiver side)
        m = measure_operation(pqc_kem_decapsulate, sk, ct, variant)
        
        dec_elapsed.append(m["elapsed_s"])
        dec_cpu.append(m["cpu_time_s"])
        dec_rss.append(m["rss_mb"])
        dec_energy.append(m["energy_j"])
        dec_util.append(m["cpu_util_percent"])
    
    avg_time = mean(enc_elapsed)
    
    return avg_time, {
        "kem_name": variant,
        "key_sizes": {
            "public_bytes": len(pk),
            "secret_bytes": len(sk),
        },
        "ciphertext_size_bytes": ct_size,
        "keygen": {
            "elapsed_s": kg["elapsed_s"],
            "cpu_time_s": kg["cpu_time_s"],
            "rss_mb": kg["rss_mb"],
            "energy_j": kg["energy_j"],
            "cpu_util_percent": kg["cpu_util_percent"],
        },
        "encapsulate": build_op_result(enc_elapsed, enc_cpu, enc_rss, enc_energy, enc_util),
        "decapsulate": build_op_result(dec_elapsed, dec_cpu, dec_rss, dec_energy, dec_util),
    }


def bench_dilithium(data, iters, variant="Dilithium3"):
    # Dilithium signature benchmark
    if not pqc_available():
        return 0, {"error": "PQC not available (liboqs missing)."}
    
    kg = measure_operation(pqc_sig_keypair, variant)
    pk, sk = kg["result"]
    
    msg = hashlib.sha256(data).digest()
    
    sig_t, sig_cpu, sig_rss, sig_energy, sig_util = [], [], [], [], []
    ver_t, ver_cpu, ver_rss, ver_energy, ver_util = [], [], [], [], []
    
    sig_size = None
    
    for _ in range(iters):
        # sign
        m = measure_operation(pqc_sign, sk, msg, variant)
        sig = m["result"]
        if sig_size is None:
            sig_size = len(sig)
        
        sig_t.append(m["elapsed_s"])
        sig_cpu.append(m["cpu_time_s"])
        sig_rss.append(m["rss_mb"])
        sig_energy.append(m["energy_j"])
        sig_util.append(m["cpu_util_percent"])
        
        # verify
        m = measure_operation(pqc_verify, pk, msg, sig, variant)
        
        ver_t.append(m["elapsed_s"])
        ver_cpu.append(m["cpu_time_s"])
        ver_rss.append(m["rss_mb"])
        ver_energy.append(m["energy_j"])
        ver_util.append(m["cpu_util_percent"])
    
    avg_time = mean(sig_t)
    
    return avg_time, {
        "alg": variant,
        "key_sizes": {
            "public_bytes": len(pk),
            "secret_bytes": len(sk),
        },
        "signature_size_bytes": sig_size,
        "keygen": {
            "elapsed_s": kg["elapsed_s"],
            "cpu_time_s": kg["cpu_time_s"],
            "rss_mb": kg["rss_mb"],
            "energy_j": kg["energy_j"],
            "cpu_util_percent": kg["cpu_util_percent"],
        },
        "sign": build_op_result(sig_t, sig_cpu, sig_rss, sig_energy, sig_util),
        "verify": build_op_result(ver_t, ver_cpu, ver_rss, ver_energy, ver_util),
    }


def bench_sphincs(iters):
    # SPHINCS+ benchmark but this is slow!
    if not pqc_available():
        return 0, {"error": "PQC not available (liboqs missing)."}
    
    # pick whatever variant is available
    try:
        variant = pick_sphincs_variant()
    except RuntimeError as e:
        return 0, {"error": str(e)}
    
    kg = measure_operation(pqc_sig_keypair, variant)
    pk, sk = kg["result"]
    
    # use small message since SPHINCS+ is already slow
    msg = hashlib.sha256(b"sphincs+ test message").digest()
    
    sig_t, sig_cpu, sig_rss, sig_energy, sig_util = [], [], [], [], []
    ver_t, ver_cpu, ver_rss, ver_energy, ver_util = [], [], [], [], []
    
    sig_size = None
    
    for _ in range(iters):
        m = measure_operation(pqc_sign, sk, msg, variant)
        sig = m["result"]
        if sig_size is None:
            sig_size = len(sig)
        
        sig_t.append(m["elapsed_s"])
        sig_cpu.append(m["cpu_time_s"])
        sig_rss.append(m["rss_mb"])
        sig_energy.append(m["energy_j"])
        sig_util.append(m["cpu_util_percent"])
        
        m = measure_operation(pqc_verify, pk, msg, sig, variant)
        
        ver_t.append(m["elapsed_s"])
        ver_cpu.append(m["cpu_time_s"])
        ver_rss.append(m["rss_mb"])
        ver_energy.append(m["energy_j"])
        ver_util.append(m["cpu_util_percent"])
    
    avg_time = mean(sig_t)
    
    return avg_time, {
        "alg": variant,
        "key_sizes": {
            "public_bytes": len(pk),
            "secret_bytes": len(sk),
        },
        "signature_size_bytes": sig_size,
        "keygen": {
            "elapsed_s": kg["elapsed_s"],
            "cpu_time_s": kg["cpu_time_s"],
            "rss_mb": kg["rss_mb"],
            "energy_j": kg["energy_j"],
            "cpu_util_percent": kg["cpu_util_percent"],
        },
        "sign": build_op_result(sig_t, sig_cpu, sig_rss, sig_energy, sig_util),
        "verify": build_op_result(ver_t, ver_cpu, ver_rss, ver_energy, ver_util),
    }


# SINGLE DATASET RUNNER

def run_single_dataset(dataset_name, algorithms, iterations):
    # Run all specified algorithms on a single dataset then returns the full output dict ready to be saved as JSON
    print(f"  Loading {dataset_name}...")
    data, payload_meta = load_dataset(dataset_name)
    
    results = {}
    
    for alg in algorithms:
        try:
            if alg == "aes":
                avg, res = bench_aes(data, iterations)
            elif alg == "rsa":
                avg, res = bench_rsa(data, iterations)
            elif alg == "ecdsa":
                avg, res = bench_ecdsa(data, iterations)
            elif alg == "kyber512":
                avg, res = bench_kyber(iterations, "Kyber512")
            elif alg == "kyber768":
                avg, res = bench_kyber(iterations, "Kyber768")
            elif alg == "kyber1024":
                avg, res = bench_kyber(iterations, "Kyber1024")
            elif alg == "dilithium2":
                avg, res = bench_dilithium(data, iterations, "Dilithium2")
            elif alg == "dilithium3":
                avg, res = bench_dilithium(data, iterations, "Dilithium3")
            elif alg == "dilithium5":
                avg, res = bench_dilithium(data, iterations, "Dilithium5")
            elif alg == "sphincs":
                avg, res = bench_sphincs(iterations)
            else:
                continue
            
            results[alg] = res
                
        except Exception as e:
            results[alg] = {"error": str(e)}
    
    return {
        "meta": get_system_info(dataset_name, payload_meta),
        "results": results,
    }


# MAIN RUNNER - loops over all datasets

def run_datasets():
    # Run benchmarks on all datasets specified in CONFIG and saves results to results_small.json, results_medium.json, etc
    print("CRYPTOGRAPHIC ALGORITHM BENCHMARK")
    
    datasets = CONFIG["datasets"]
    algorithms = CONFIG["algorithms"]
    iterations = CONFIG["iterations"]
    
    print(f"Datasets: {', '.join(datasets)}")
    print(f"Algorithms: {', '.join(algorithms)}")
    print(f"Iterations per algorithm: {iterations}")
    
    for dataset in datasets:
        print(f"\n[{dataset.upper()}] Starting benchmarks...")
        
        output = run_single_dataset(dataset, algorithms, iterations)
        
        # save to file
        filename = f"results_{dataset}.json"
        with open(filename, "w") as f:
            json.dump(output, f, indent=4)
        
        print(f"  -> Saved to {filename}")
    
    print("\nAll benchmarks complete!")

# ENTRY POINT

if __name__ == "__main__":
    run_datasets()