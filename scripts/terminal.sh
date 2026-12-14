# Shared by the Bash menu and launcher. Disable styling before any output
# gets redirected or mixed into a container's pseudo-terminal.
ui_heading='' ui_info='' ui_ok='' ui_warn='' ui_error='' ui_reset=''
if [[ -t 0 && -t 1 && -t 2 && ${TERM:-dumb} != dumb && -z ${NO_COLOR:-} && ${WG_PLAIN:-} != 1 ]]; then
    ui_heading=$'\033[1;36m'
    ui_info=$'\033[36m'
    ui_ok=$'\033[32m'
    ui_warn=$'\033[33m'
    ui_error=$'\033[31m'
    ui_reset=$'\033[0m'
else
    # Cover external tools invoked on the host, including verbose builds.
    export NO_COLOR=1
fi

ui_line() {
    printf '%s%s%s\n' "$1" "$2" "$ui_reset"
}
