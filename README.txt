Cryptographic Benchmarking Project

Python version tested: 3.11+

Setup
python3 -m venv venv
On Windows: source venv\Scripts\activate
pip install -r requirements.txt

Run Benchmark
python benchmark.py
This will:
Run benchmarks on datasets: small, medium, mixed, large

Save results to:
results_small.json
results_medium.json
results_mixed.json
results_large.json

Generate Visualizations
python benchmark_vis.py

Plots will be saved in the output directory.