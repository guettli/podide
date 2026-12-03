#!/bin/sh
# podide sshd devcontainer feature. At build time (here, as root) it
# installs openssh-server and two scripts:
#
#   /usr/local/bin/podide-sshd               runs sshd as the workspace user
#   /usr/local/libexec/podide-sshd-prepare   root step at workspace start
#
# and stores the gateway's user CA key (option userCaKey) in
# /etc/podide/user_ca.pub. The account changes sshd needs are made by
# podide-sshd-prepare when a workspace starts, not here: features run in
# name order, so a later feature may still create the user or the group.
set -eu

installed=
if { [ ! -x /usr/sbin/sshd ] && ! command -v sshd >/dev/null 2>&1; } || ! command -v ssh-keygen >/dev/null 2>&1; then
	installed=1
	if command -v apt-get >/dev/null 2>&1; then
		export DEBIAN_FRONTEND=noninteractive
		apt-get update
		apt-get install -y --no-install-recommends openssh-server
		rm -rf /var/lib/apt/lists/*
	elif command -v apk >/dev/null 2>&1; then
		apk add --no-cache openssh-server openssh-keygen
	elif command -v dnf >/dev/null 2>&1; then
		dnf install -y openssh-server
		dnf clean all
	elif command -v microdnf >/dev/null 2>&1; then
		microdnf install -y openssh-server
		microdnf clean all
	elif command -v yum >/dev/null 2>&1; then
		yum install -y openssh-server
		yum clean all
	else
		echo "podide-sshd: no supported package manager (apt-get, apk, dnf, microdnf, yum)" >&2
		exit 1
	fi
fi
if [ -n "$installed" ]; then
	# Host keys the package generated would be the same in every container
	# of the image; podide-sshd makes its own per workspace.
	rm -f /etc/ssh/ssh_host_*
fi

install -d -m 0755 /usr/local/bin /usr/local/libexec /etc/podide
install -m 0755 ./podide-sshd /usr/local/bin/podide-sshd
install -m 0755 ./podide-sshd-prepare /usr/local/libexec/podide-sshd-prepare
if [ -n "${USERCAKEY:-}" ]; then
	printf '%s\n' "$USERCAKEY" >/etc/podide/user_ca.pub
	chmod 0644 /etc/podide/user_ca.pub
fi
