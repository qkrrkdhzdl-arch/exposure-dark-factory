"""Deterministic exposure planning with simultaneous dependency bundles."""
from versions import parse


def make_plan(state, day, slots):
    plan = {"day": day, "slots": slots, "upgrades": []}
    if slots <= 0:
        return plan
    parsed, intervals, requirements, releases = {}, {}, {}, {}
    closures, rankings, contexts, compatibility = {}, {}, {}, {}

    def package_key(record):
        return record.get("ecosystem", "plain") + "/" + record["package"]

    def numeric(spelling, eco):
        key = (eco, spelling)
        if key not in parsed:
            parsed[key] = parse(spelling, eco)
        return parsed[key]

    def bounds(record, eco):
        key = (eco, record["introduced"], record["fixed"])
        if key not in intervals:
            intervals[key] = tuple(numeric(v, eco) if v is not None else None
                                   for v in key[1:])
        return intervals[key]

    def contains(interval, value):
        low, high = interval
        return (low is None or value >= low) and (high is None or value < high)

    def outgoing(package, spelling):
        key = (package, spelling)
        if key not in requirements:
            eco = package.split("/", 1)[0]
            requirements[key] = tuple(
                (eco + "/" + r["package"], bounds(r["range"], eco))
                for r in state.get("requirements", {}).get(package, {}).get(spelling, []))
        return requirements[key]

    advisory_ranges = {}
    for aid, advisory in state["advisories"].items():
        package = package_key(advisory)
        eco = advisory.get("ecosystem", "plain")
        advisory_ranges.setdefault(package, []).append(
            (aid, tuple(bounds(r, eco) for r in advisory["ranges"])))

    def options(package):
        if package not in releases:
            eco = package.split("/", 1)[0]
            yanked = {numeric(v, eco)
                      for v, when in state.get("yanks", {}).get(package, {}).items()
                      if when <= day}
            choices = []
            for spelling, when in state["releases"].get(package, {}).items():
                value = numeric(spelling, eco)
                if when > day or value in yanked:
                    continue
                choices.append((value, spelling))
                key = (package, value)
                if key not in closures:
                    closures[key] = frozenset(
                        aid for aid, ranges in advisory_ranges.get(package, [])
                        if not any(contains(r, value) for r in ranges))
            releases[package] = tuple(sorted(choices))
        return releases[package]

    frozen = {f["deployment_id"] for f in state.get("freezes", [])
              if f["from"] <= day <= f["until"]}
    installed = {
        dep_id: {package_key(p): p["version"] for p in dep["packages"]}
        for dep_id, dep in state["deployments"].items()
        if dep_id not in frozen and day % 7 in dep["windows"]}
    groups = {}
    for exposure in state["exposures"].values():
        if any(a["deployment_id"] == exposure["deployment_id"] and a["advisory_id"] == exposure["advisory_id"]
               and a["from"] <= day <= a["until"] for a in state.get("acceptances", [])):
            continue
        dep_id, package = exposure["deployment_id"], package_key(exposure)
        if dep_id in installed and package in installed[dep_id]:
            groups.setdefault((dep_id, package), []).append(exposure)

    candidates = []
    for (dep_id, package), exposures in sorted(groups.items()):
        eco = package.split("/", 1)[0]
        current = numeric(installed[dep_id][package], eco)
        criticality = state["deployments"][dep_id]["criticality"]
        weighted = []
        for exposure in exposures:
            advisory = state["advisories"][exposure["advisory_id"]]
            exploited = advisory["exploited_day"]
            weight = (criticality * advisory["severity"] *
                      (10 if exploited is not None and exploited <= day else 1) *
                      (5 if day > exposure["fix_by"] else 1))
            weighted.append((exposure["advisory_id"], weight))
        signature = (package, current, tuple(sorted(weighted)))
        if signature not in rankings:
            ranked = []
            for value, spelling in options(package):
                if value <= current:
                    continue
                closed = closures[package, value]
                weights = [weight for aid, weight in weighted if aid in closed]
                if weights:
                    ranked.append((-sum(weights), -len(weights), value, spelling))
            rankings[signature] = sorted(ranked)
        for score, count, value, spelling in rankings[signature]:
            candidates.append((score, count, dep_id, package, value, spelling))
    candidates.sort()
    selected, used = {}, set()

    def slot(dep_id, package, value):
        eco, name = package.split("/", 1)
        return (eco, name, dep_id if eco == "plain" else value)

    def context(dep_id):
        if dep_id in contexts:
            return contexts[dep_id]
        domains, neighbors = {}, {}
        for package, spelling in sorted(installed[dep_id].items()):
            eco = package.split("/", 1)[0]
            current = numeric(spelling, eco)
            # Scan spellings can be aliases of the release owning requirements.
            canonical = min((v for v in state["releases"].get(package, {})
                             if numeric(v, eco) == current), default=spelling)
            choices = [(current, canonical, False)]
            choices.extend((value, ver, True) for value, ver in options(package)
                           if value > current)
            domains[package] = tuple(choices)
            neighbors[package] = set()
        for package, choices in domains.items():
            valid = []
            for choice in choices:
                value, spelling, upgraded = choice
                acceptable = True
                for target, interval in outgoing(package, spelling):
                    if target not in domains:
                        if upgraded:
                            acceptable = False
                    elif target == package:
                        if upgraded and not contains(interval, value):
                            acceptable = False
                    else:
                        neighbors[package].add(target)
                        neighbors[target].add(package)
                if acceptable:
                    valid.append(choice)
            domains[package] = tuple(valid)
        neighbors = {p: tuple(sorted(n)) for p, n in neighbors.items()}
        contexts[dep_id] = domains, neighbors
        return domains, neighbors

    def compatible(left, a, right, b):
        key = (left, a, right, b)
        if key not in compatibility:
            # Ignore unrelated preexisting violations, not changed endpoints.
            valid = True
            if a[2] or b[2]:
                valid = (all(contains(interval, b[0])
                             for target, interval in outgoing(left, a[1])
                             if target == right) and
                         all(contains(interval, a[0])
                             for target, interval in outgoing(right, b[1])
                             if target == left))
            compatibility[key] = valid
            compatibility[right, b, left, a] = valid
        return compatibility[key]

    def bundle(dep_id, package, value, spelling):
        base, neighbors = context(dep_id)
        domains = base.copy()
        seed = (value, spelling, True)
        if seed not in domains[package]:
            return None
        domains[package] = (seed,)
        for (chosen_dep, chosen_package), choice in selected.items():
            if chosen_dep == dep_id:
                domains[chosen_package] = (choice,)

        # Exhaustive iterative DFS supports cycles without a depth/time cutoff.
        pending = [domains]
        while pending:
            domains = pending.pop()
            changed, feasible = True, True
            while changed and feasible:
                changed = False
                mandatory = set(used)
                for p, choices in domains.items():
                    if not choices:
                        feasible = False
                        break
                    possible = {slot(dep_id, p, c[0]) for c in choices if c[2]}
                    if all(c[2] for c in choices) and len(possible) == 1:
                        mandatory.update(possible)
                if not feasible or len(mandatory) > slots:
                    feasible = False
                    break
                for p, choices in domains.items():
                    reduced = tuple(c for c in choices if
                                    (not c[2] or len(mandatory | {slot(dep_id, p, c[0])}) <= slots)
                                    and all(any(compatible(p, c, q, other)
                                                for other in domains[q])
                                            for q in neighbors[p]))
                    if not reduced:
                        feasible = False
                        break
                    if reduced != choices:
                        domains[p] = reduced
                        changed = True
            if not feasible:
                continue

            def preference(p, choice):
                return (choice[2], slot(dep_id, p, choice[0]) not in used,
                        choice[0], choice[1])

            # Prefer no support change, then reuse, then the smallest release.
            final = {p: min(choices, key=lambda c: preference(p, c))
                     for p, choices in domains.items()}
            conflicts = [(p, q) for p in domains for q in neighbors[p]
                         if p < q and not compatible(p, final[p], q, final[q])]
            final_slots = used | {slot(dep_id, p, c[0])
                                  for p, c in final.items() if c[2]}
            if not conflicts and len(final_slots) <= slots:
                return {p: c for p, c in final.items() if c[2]}
            if conflicts:
                variables = {p for pair in conflicts for p in pair
                             if len(domains[p]) > 1}
            else:
                variables = {p for p, choices in domains.items()
                             if len(choices) > 1 and final[p][2]}
            if not variables:
                continue
            variable = min(variables, key=lambda p: (len(domains[p]), p))
            choices = sorted(domains[variable], key=lambda c: preference(variable, c))
            for choice in reversed(choices):
                branch = domains.copy()
                branch[variable] = (choice,)
                pending.append(branch)
        return None

    # A later bundle may make an earlier rejected target share an existing slot.
    # Exhausting a complete pass establishes maximality with selections fixed.
    while True:
        added = False
        for _, _, dep_id, package, value, spelling in candidates:
            if (dep_id, package) in selected:
                continue
            if slot(dep_id, package, value) not in used and len(used) >= slots:
                continue
            extension = bundle(dep_id, package, value, spelling)
            if extension is None:
                continue
            for p, choice in sorted(extension.items()):
                if (dep_id, p) in selected:
                    continue
                selected[dep_id, p] = choice
                used.add(slot(dep_id, p, choice[0]))
                eco, name = p.split("/", 1)
                plan["upgrades"].append({"deployment_id": dep_id, "ecosystem": eco,
                                         "package": name, "version": choice[1]})
            added = True
        if not added:
            return plan
