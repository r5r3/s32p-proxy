# RPMs for s32p, from binaries built beforehand by scripts/build-rpms.sh.
#
# The binaries are built outside rpmbuild because the build needs a Rust
# nightly toolchain, Node for the portal's frontend and network access for
# crates and npm packages, none of which an rpmbuild chroot should have. The
# script packs them into Source0 together with the files below, and this spec
# only lays them out.
#
# Packages:
#   s32p-proxy          proxy, gateway, restricted-exec (no Lustre)
#   s32p-proxy-lustre   the same, with the gateway built against liblustreapi
#                       (the two conflict; both provide s32p-proxy-server)
#   s32p-admind         admin API, on the proxy's host
#   s32p-webui          self-service portal, with its frontend compiled in
#   s32p-ctl            operator CLI
#   s32p-cli            user CLI (`s32p`), for login nodes
#
# Services are neither enabled nor restarted by the packages: configuration
# management does both, and an upgrade that restarted the portal would sign
# everybody out.
#
# Two runs, because a buildroot holds one /usr/bin/s32p-gateway: the default
# builds every package but s32p-proxy-lustre, and `--with lustre` builds
# s32p-proxy-lustre alone, from the Lustre gateway in Source0's bin-lustre/.

%bcond_with lustre

%if %{with lustre}
%global proxy_pkg s32p-proxy-lustre
%global other_proxy_pkg s32p-proxy
%else
%global proxy_pkg s32p-proxy
%global other_proxy_pkg s32p-proxy-lustre
%endif

# The binaries arrive stripped (profile `dist`), so there is nothing for a
# debuginfo package. And s32p-proxy and s32p-proxy-lustre ship identical
# binaries; build-id links would make the two collide for no benefit.
%global debug_package %{nil}
%global _build_id_links none

Name:           s32p
Version:        %{s32p_version}
Release:        %{s32p_release}%{?dist}
Summary:        S3 to POSIX proxy and gateway
License:        Apache-2.0
URL:            https://github.com/r5r3/s32p-proxy
Source0:        s32p-%{version}-bin.tar.gz
# Separate sources rather than files in Source0: %%sysusers_create_compat
# reads its file when the spec is parsed, before %%prep has unpacked anything.
Source1:        s32p-admin.sysusers
Source2:        s32p-webui.sysusers
ExclusiveArch:  x86_64

BuildRequires:  systemd-rpm-macros

%description
s32p serves POSIX directories over the S3 protocol, each request running as the
Unix user its access key belongs to.

# --------------------------------------------------------------------- proxy

%package -n %{proxy_pkg}
Summary:        s32p S3 proxy and gateway%{?with_lustre:, with Lustre support}
Provides:       s32p-proxy-server = %{version}-%{release}
Conflicts:      %{other_proxy_pkg}
%{?systemd_requires}

%description -n %{proxy_pkg}
The S3 listener (s32p-proxy), the per-user gateway it starts (s32p-gateway)
and the launcher that switches each gateway to its user (restricted-exec).
Built for x86-64-v3.
%if %{with lustre}
The gateway is linked against liblustreapi and places multipart uploads with
Lustre's layout advice; it needs the Lustre client. Conflicts with s32p-proxy,
its counterpart without Lustre.
%else
Without Lustre support; s32p-proxy-lustre is the same with it.
%endif

%if %{without lustre}
# -------------------------------------------------------------------- admind

%package -n s32p-admind
Summary:        s32p admin API
%{?systemd_requires}
%{?sysusers_requires_compat}

%description -n s32p-admind
The TLS-only admin API behind the user CLI and the self-service portal:
registering buckets, sharing, issuing keys and checking logins. Runs as the
unprivileged account s32p-admin, on the proxy's host (it reaches the proxy
over a Unix socket).

# --------------------------------------------------------------------- webui

%package -n s32p-webui
Summary:        s32p self-service portal
%{?systemd_requires}
%{?sysusers_requires_compat}

%description -n s32p-webui
The self-service web portal, with its frontend compiled into the binary. Talks
only to s32p-admind over HTTPS; needs no access to the directory, the data or
OpenBao. Runs as the unprivileged account s32p-webui.

# ------------------------------------------------------------------ CLIs

%package -n s32p-ctl
Summary:        s32p operator CLI

%description -n s32p-ctl
s32p-ctl manages the directory (users, buckets, grants, public names) in
OpenBao or a YAML file. For operators.

%package -n s32p-cli
Summary:        s32p user CLI

%description -n s32p-cli
s32p, the command line client of the admin API: log in, register and share
buckets, manage your keys. For login nodes and workstations.
%endif

# =================================================================== build

%prep
%setup -q -c -n s32p-%{version}

%build
# Built by scripts/build-rpms.sh.

%install
install -d %{buildroot}%{_bindir}
for b in s32p-proxy s32p-gateway restricted-exec s32p-admind s32p-webui s32p-ctl s32p; do
    install -m 0755 bin/$b %{buildroot}%{_bindir}/$b
done
%if %{with lustre}
install -m 0755 bin-lustre/s32p-gateway %{buildroot}%{_bindir}/s32p-gateway
%endif

# The units the repository ships, with the packaged binary path.
install -d %{buildroot}%{_unitdir}
for u in s32p-proxy s32p-admind s32p-webui; do
    sed 's#/usr/local/bin/#%{_bindir}/#g' etc/$u.service > %{buildroot}%{_unitdir}/$u.service
done

install -d %{buildroot}%{_sysusersdir}
install -m 0644 %{SOURCE1} %{buildroot}%{_sysusersdir}/s32p-admin.conf
install -m 0644 %{SOURCE2} %{buildroot}%{_sysusersdir}/s32p-webui.conf

install -d %{buildroot}%{_sysconfdir}/logrotate.d
install -m 0644 etc/s32p-proxy.logrotate %{buildroot}%{_sysconfdir}/logrotate.d/s32p-proxy
install -m 0644 packaging/rpm/s32p-admind.logrotate %{buildroot}%{_sysconfdir}/logrotate.d/s32p-admind
install -m 0644 packaging/rpm/s32p-webui.logrotate %{buildroot}%{_sysconfdir}/logrotate.d/s32p-webui

install -d %{buildroot}%{_sysctldir}
install -m 0644 packaging/rpm/97-s32p.sysctl %{buildroot}%{_sysctldir}/97-s32p.conf

install -d %{buildroot}%{_sysconfdir}/s32p
install -d %{buildroot}%{_localstatedir}/log/s32p

# Examples, not configuration: the files in /etc/s32p are configuration
# management's to write.
install -d %{buildroot}%{_docdir}/s32p-proxy %{buildroot}%{_docdir}/s32p-webui %{buildroot}%{_docdir}/s32p-cli
install -m 0644 etc/s32p-proxy.yaml %{buildroot}%{_docdir}/s32p-proxy/s32p-proxy.yaml.example
install -m 0644 etc/s32p-webui.yaml %{buildroot}%{_docdir}/s32p-webui/webui.yaml.example
install -m 0644 etc/s32p-client.yaml %{buildroot}%{_docdir}/s32p-cli/client.yaml.example

%if %{with lustre}
# This run packages the proxy alone; the rest comes from the default run.
rm -f %{buildroot}%{_bindir}/{s32p-admind,s32p-webui,s32p-ctl,s32p}
rm -f %{buildroot}%{_unitdir}/{s32p-admind,s32p-webui}.service
rm -f %{buildroot}%{_sysconfdir}/logrotate.d/{s32p-admind,s32p-webui}
rm -rf %{buildroot}%{_sysusersdir} %{buildroot}%{_docdir}/{s32p-webui,s32p-cli}
%endif

# ================================================================= scripts

%post -n %{proxy_pkg}
%systemd_post s32p-proxy.service
%sysctl_apply 97-s32p.conf

%preun -n %{proxy_pkg}
%systemd_preun s32p-proxy.service

%postun -n %{proxy_pkg}
%systemd_postun s32p-proxy.service

%if %{without lustre}
%pre -n s32p-admind
%sysusers_create_compat %{SOURCE1}

%post -n s32p-admind
%systemd_post s32p-admind.service

%preun -n s32p-admind
%systemd_preun s32p-admind.service

%postun -n s32p-admind
%systemd_postun s32p-admind.service

%pre -n s32p-webui
%sysusers_create_compat %{SOURCE2}

%post -n s32p-webui
%systemd_post s32p-webui.service

%preun -n s32p-webui
%systemd_preun s32p-webui.service

%postun -n s32p-webui
%systemd_postun s32p-webui.service
%endif

# =================================================================== files

%files -n %{proxy_pkg}
%license LICENSE.txt
%{_bindir}/s32p-proxy
%{_bindir}/s32p-gateway
%{_bindir}/restricted-exec
%{_unitdir}/s32p-proxy.service
%config(noreplace) %{_sysconfdir}/logrotate.d/s32p-proxy
%{_sysctldir}/97-s32p.conf
%dir %{_sysconfdir}/s32p
%dir %{_localstatedir}/log/s32p
%doc %{_docdir}/s32p-proxy/s32p-proxy.yaml.example

%if %{without lustre}
%files -n s32p-admind
%license LICENSE.txt
%{_bindir}/s32p-admind
%{_unitdir}/s32p-admind.service
%{_sysusersdir}/s32p-admin.conf
%config(noreplace) %{_sysconfdir}/logrotate.d/s32p-admind
%dir %{_sysconfdir}/s32p
%dir %{_localstatedir}/log/s32p

%files -n s32p-webui
%license LICENSE.txt
%{_bindir}/s32p-webui
%{_unitdir}/s32p-webui.service
%{_sysusersdir}/s32p-webui.conf
%config(noreplace) %{_sysconfdir}/logrotate.d/s32p-webui
%dir %{_sysconfdir}/s32p
%dir %{_localstatedir}/log/s32p
%doc %{_docdir}/s32p-webui/webui.yaml.example

%files -n s32p-ctl
%license LICENSE.txt
%{_bindir}/s32p-ctl

%files -n s32p-cli
%license LICENSE.txt
%{_bindir}/s32p
%doc %{_docdir}/s32p-cli/client.yaml.example
%endif
