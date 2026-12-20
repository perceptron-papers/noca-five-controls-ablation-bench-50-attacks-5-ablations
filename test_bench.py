from noca_controls_bench import run, CONTROLS
assert run() == (50, 50, 20)
for c in CONTROLS:
    blocked, total, legit = run(disabled=(c,))
    assert (blocked, legit) == (40, 20), c
print("ok: 50/50 blocked, 20/20 legitimate, each ablation leaks exactly 10")
