# Client-to-Server Case IDs

## Client-to-Server Case ID Namespace

The `-x <id>` value shared by `tests/test_client` and `tests/test_server`
selects case-specific behavior. A case ID is a permanent behavior identifier,
not a reusable execution slot.

The following registry records IDs present in the current tree or previously
used in repository history. Range boundaries are inclusive. ID `0` means the
normal/default path and must not be allocated. Because the older ranges contain
cross-layer assignments, the complete `[1, 704]` range is frozen for new IDs,
including gaps.

The registry is the permanent ledger for merged and historical allocations.
It cannot show every unmerged branch, so each open pull request also holds a
temporary reservation for every literal case ID present at its published head
in the endpoint runner tree, `scripts/case_test.sh`, `tests/test_client.c`, or
`tests/test_server.c`. Include the former `case_test/` path when scanning
history and open branches based before the relocation.

| Range | Existing namespace | Permanently reserved IDs |
|-------|--------------------|--------------------------|
| `[1, 99]` | Legacy cross-layer QUIC, TLS, HTTP/3, and callback cases | `1-53`, `55-57`, `80`, `99` |
| `[100, 149]` | Multipath QUIC and path management | `100-110` |
| `[150, 199]` | HTTP/3 and QPACK settings | `150-153` |
| `[200, 299]` | QUIC DATAGRAM and HTTP/3 datagram | `200-211` |
| `[300, 399]` | HTTP/3 extension bytestream | `300-315` |
| `[400, 499]` | Transport connection settings and extensions | `400`, `450-455` |
| `[500, 599]` | Frozen legacy cross-layer overflow | `500-502` |
| `[600, 699]` | Frozen test-runtime and transport mechanics | `600-601` |
| `[700, 704]` | Frozen protocol-regression overflow | `700-704` |

New cases must allocate from the following layer or module namespace. Update
the allocated-ID column in the same pull request. An ID remains listed after
its case is retired so later changes cannot reuse it.

| Range | New-case namespace | Allocated IDs |
|-------|--------------------|---------------|
| `[705, 799]` | QUIC Transport core | `705-727`, `737-757`, `759`, `761-762`, `764-766`, `793-794` |
| `[800, 899]` | Recovery and congestion control | `800`, `804-805`, `812-813` |
| `[900, 999]` | QUIC-TLS | `900`, `902-905`, `909-912`, `947-948` |
| `[1000, 1099]` | HTTP/3 framing, streams, and settings | `1000-1021`, `1026-1027`, `1030-1035` |
| `[1100, 1149]` | QPACK | None |
| `[1150, 1199]` | HTTP priority | None |
| `[1200, 1299]` | QUIC DATAGRAM | `1201-1202` |
| `[1300, 1399]` | Multipath QUIC | `1302`, `1386-1387` |
| `[1400, 1499]` | MoQT | `1404-1405` (Track-stream object payload length over/within limit), `1441-1451`, `1453-1456`, `1457-1459` (Native QUIC 0-RTT startup, rejection and flag compatibility), `1466-1484`, `1491-1498` |
| `[1500, 1599]` | LOC and MSF application protocols | None |
| `[1600, 1699]` | FEC and experimental transport extensions | None |
| `[1700, 1799]` | Common runtime, public API, and test harness | `1702-1703`, `1706`, `1713-1716`, `1719-1721` |

Apply these allocation rules before running a new case:

1. Give every new `case_print_result` behavior its own unused ID. The paired
   happy-path and abnormal-path cases must have different IDs.
2. Do not assign an active or retired ID to a new behavior. An existing case
   may keep its ID only when its original behavior contract remains intact.
3. Select the range for the lowest protocol layer or module that owns the
   behavior. Cross-layer cases use the lowest layer that injects the condition.
4. Refresh the intended base, then search the current tree and Git history
   before allocating an ID:

   ```bash
   git fetch origin main
   case_id=1000  # replace with the candidate ID
   rg -n -- "(^|[^0-9])${case_id}([^0-9]|$)" \
       tests/case_test/ scripts/case_test.sh tests/test_client.c tests/test_server.c
   git log --all -G \
       "(^|[^0-9])${case_id}([^0-9]|$)" -- \
       case_test/ tests/case_test/ scripts/case_test.sh tests/test_client.c tests/test_server.c
   ```

   Both commands must return no prior allocation.
5. Query every open pull request targeting `main` and inspect the exact head
   commit SHA returned by the query:

   ```bash
   gh api --paginate \
       "repos/alibaba/xquic/pulls?state=open&base=main&per_page=100" \
       --jq '.[] | {number, created_at, head_sha: .head.sha, url: .html_url}'
   ```

   For each result other than the current pull request, fetch
   `refs/pull/<number>/head`, verify that its fetched commit equals the reported
   `head_sha`, and search the runner and selector paths for the candidate as a
   complete numeric token. For example:

   ```bash
   pr=123
   head_sha=<head_sha-from-query>
   pr_ref="refs/xquic-harness/pr-${pr}-${head_sha}"
   cleanup_case_ref() { git update-ref -d "${pr_ref}"; }
   trap cleanup_case_ref EXIT HUP INT TERM
   git fetch --quiet origin "refs/pull/${pr}/head:${pr_ref}"
   test "$(git rev-parse "${pr_ref}")" = "${head_sha}"
   git grep -n -E "(^|[^0-9])${case_id}([^0-9]|$)" "${pr_ref}" -- \
       case_test/ tests/case_test/ scripts/case_test.sh tests/test_client.c tests/test_server.c
   cleanup_case_ref
   trap - EXIT HUP INT TERM
   ```

   A match means that pull request already reserves the candidate. A failed
   query, fetch, or head-SHA check is inconclusive and fails the allocation
   gate; it must not be treated as an empty result. Record the query time, each
   candidate ID, the number of open pull-request heads checked, the current
   pull request excluded (if any), and any conflicting PR number and head SHA.
6. Add the allocated ID to this registry, implement the matching client and
   server selector behavior, and retain the ID, namespace, case name, command,
   and result in ignored local validation evidence.
7. After the local tests pass and immediately before creating or updating the
   pull request, repeat the open-PR scan. The final validation evidence must use
   this second snapshot; an earlier acceptance-stage scan is not sufficient.
8. Publish a pull request that introduces new case IDs, or an updated head that
   changes them, in draft. Immediately scan again with the current pull request
   included. This closes the race in which two contributors both passed their
   pre-publication scans. If no duplicate exists, retain the result locally and
   apply the [remaining review gates](delivery.md#aggregate-gate). If duplicate
   IDs exist, the lowest pull-request number keeps each reservation. Every later
   pull request using that ID must remain or return to draft, allocate a new
   ID, update all selectors and this registry, rerun the complete validation
   gate, and refresh its evidence. A reservation is released when its pull
   request closes without merge or publishes a head that no longer contains
   the ID.

If an allocation conflicts, mark local regression incomplete in the PR
summary and identify the conflicting ID and pull request.
