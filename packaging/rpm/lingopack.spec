Name:           lingopack
Version:        0.0.1
Release:        1%{?dist}
Summary:        Language-agnostic build engine with isolated execution and verifiable artifacts
License:        Apache-2.0
URL:            https://github.com/LingoQL/lingopack
Source0:        %{name}-%{version}-x86_64-unknown-linux-gnu.tar.gz
BuildArch:      x86_64

%description
LingoPack builds applications from many languages with isolated execution, content-addressed caching, SBOMs, provenance, and verification.

%prep
%setup -q -c -T
tar -xzf %{SOURCE0}

%install
mkdir -p %{buildroot}%{_bindir}
install -m 0755 lingopack %{buildroot}%{_bindir}/lingopack

%files
%{_bindir}/lingopack

%changelog
* Tue Dec 29 2026 LingoQL <https://github.com/LingoQL/lingopack> - 0.0.1-1
- Initial v0.0.1 packaging
