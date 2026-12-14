# Sourced by scripts/container. Only the collector receives deployment credentials.
# Large offline databases (especially Ubuntu) can exceed 3 GiB during matching.
viewer=false
if [[ $operation == security-reports || $operation == security-critical ]]; then viewer=true; fi
memory_gib=${WG_OSV_MEMORY_GIB-3}
if [[ $viewer == false && ! $memory_gib =~ ^[1-9][0-9]?$ ]]; then
    fail 'Set WG_OSV_MEMORY_GIB to a whole number from 1 to 99.'
fi
scan_root="$project_root/.container/security"
for directory in "$project_root/.container" "$scan_root" "$scan_root/reports" "$scan_root/databases"; do
    [[ ! -L $directory ]] || fail 'Refusing a symlink in the security report path.'
    if [[ ! -d $directory ]]; then mkdir -m 700 -- "$directory"; fi
    [[ -O $directory ]] || fail 'Security directories must belong to your account.'
done
chmod 700 -- "$scan_root" "$scan_root/reports" "$scan_root/databases"
if [[ ${WG_VERBOSE:-} != 1 ]]; then quiet_build=true; fi
build_image security-tools
scanner=$image_id
if [[ $viewer == true ]]; then
    [[ $# == 0 ]] || fail "Usage: make $operation"
    if [[ $operation == security-critical && -n ${WG_SERVER:-} ]]; then run_args+=(--env WG_SERVER); fi
    mount_file "$scan_root/reports" /reports readonly
else
    [[ $build_dir != *,* && $build_dir != *$'\n'* ]] || fail 'Choose a TMPDIR without commas or newlines.'
    mkdir -m 700 -- "$build_dir/artifacts"
    build_image runtime
    mount_file "$build_dir/artifacts" /artifacts rw
    mount_file "$scan_root/reports" /history readonly
    if [[ $compact == false && ${WG_VERBOSE:-} != 1 ]]; then run_args+=(--env WG_COMPACT=1); fi
    "$engine" "${run_args[@]}" "$image_id" "$operation" "$@" || exit 2

    # Start with fresh arguments. No SSH agent, host keys, inventory or engine socket.
    # Reserve a quarter of the container budget for Python and non-Go memory.
    run_args=(run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges
        --user "$host_uid:$host_gid" --pids-limit=256 --memory="${memory_gib}g"
        --env "WG_OSV_MEMORY_GIB=$memory_gib" --env "GOMEMLIMIT=$((memory_gib * 768))MiB"
        --tmpfs /tmp:rw,nosuid,nodev,size=2g)
    if [[ $engine_version == *[Pp]odman* ]]; then run_args+=(--userns=keep-id); fi
    if [[ -t 0 && -t 1 ]]; then run_args+=(--tty); fi
    if [[ -z $ui_reset ]]; then run_args+=(--env NO_COLOR=1); fi
    # Only the report writer can confirm that a scan completed with findings.
    if [[ ${WG_MENU:-} == 1 || ( ${WG_SCAN_MAKE:-} == 1 && -t 0 && -t 1 && -t 2 ) ]]; then
        run_args+=(--env WG_SCAN_INTERACTIVE=1)
    fi
    mount_file "$build_dir/artifacts" /artifacts readonly
    if [[ -f $build_dir/artifacts/os-release ]]; then
        mount_file "$build_dir/artifacts/os-release" /etc/os-release readonly
        mount_file "$build_dir/artifacts/dpkg" /var/lib/dpkg readonly
    fi
    mount_file "$scan_root/databases" /databases rw
    report_dir=$(mktemp -d "$scan_root/reports/run.$(date -u +%Y%m%dT%H%M%SZ).XXXXXXXX")
    mount_file "$report_dir" /reports rw
    printf 'Saving reports under %s/\n' "${report_dir#"$project_root/"}"
fi
if [[ ${WG_VERBOSE:-} == 1 ]]; then run_args+=(--env WG_VERBOSE=1); fi
scan_status=0
"$engine" "${run_args[@]}" "$scanner" "$operation" || scan_status=$?
if [[ $scan_status == 137 && $viewer == false ]]; then
    ui_line "$ui_error" "Scanner container killed. Check controller memory and the ${memory_gib} GiB limit (WG_OSV_MEMORY_GIB)." >&2
    scan_status=2
fi
