# Run inside the authenticated command channel. Match the package to its listener.
set -eu
[ -d /run/systemd/system ] && command -v apt-get >/dev/null || exit 1
id_os=$(sed -n 's/^ID=//p' /etc/os-release | tr -d "\"'")
p=$$
while [ "$p" -gt 1 ]; do
    for unit in ssh.service sshd.service; do
        main=$(systemctl show "$unit" -p MainPID --value 2>/dev/null || :)
        [ "$main" = "$p" ] || continue
        exe=$(readlink "/proc/$main/exe" || :)
        if [ -z "$exe" ]; then
            exe=$(systemctl show "$unit" -p ExecStart --value | sed -n 's/^{ path=\([^ ;]*\) ;.*/\1/p')
        fi
        case "$exe" in /*/sshd) ;; *) exit 1 ;; esac
        case "$id_os" in
            debian|ubuntu|kali|linuxmint|pop)
                dpkg-query -S "$exe" | grep -Eq '^openssh-server(:[^: ]+)?: ' || exit 1 ;;
            alt|altlinux)
                [ "$(rpm -qf --qf '%{NAME}' "$exe")" = openssh-server ] || exit 1 ;;
            *) exit 1 ;;
        esac
        if [ "$(id -u)" = 0 ] || sudo -n -- sh -c 'test "$(id -u)" = 0' 2>/dev/null; then
            echo FSRDP-UPDATE:ready
        else
            echo FSRDP-UPDATE:admin
        fi
        exit 0
    done
    p=$(awk '/^PPid:/ {print $2}' "/proc/$p/status") || exit 1
done
exit 1
