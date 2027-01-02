import collections, json, statistics, sys

times = collections.defaultdict(list)
for line in open(sys.argv[1]):
    folders, name, seconds = json.loads(line)
    times[folders, name].append(seconds)
print("| Folders | Build | Rounds | Median | Min | Max |\n|---|---|---|---|---|---|")
for (folders, name), all_times in sorted(times.items()):
    print(f"| {folders} | {name} | {len(all_times)} | {statistics.median(all_times):.2f} s | {min(all_times):.2f} s | {max(all_times):.2f} s |")
