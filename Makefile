# See LICENSE for licensing information.

PROJECT = corral
PROJECT_DESCRIPTION = QUIC backends for Erlang/OTP.
PROJECT_VERSION = 0.1.0

# Dependencies.

LOCAL_DEPS = public_key

# @todo Make sure it still works if using CORRAL_DEPS=quicer or with both.
# @todo And then remove quicer by default?
CORRAL_DEPS ?= quic quicer
export CORRAL_DEPS

DEPS = $(CORRAL_DEPS)
TEST_DEPS = quic

dep_quic = git https://github.com/benoitc/erlang_quic 3.6.0
dep_quicer = git https://github.com/emqx/quic main

# quicer builds the MsQuic NIF from this tag. Its Makefile assigns
# MSQUIC_VERSION with ?=, so the exported value replaces the copy in
# the quicer tree.
MSQUIC_VERSION ?= v2.6.5
export MSQUIC_VERSION

TEST_DEPS = ct_helper
dep_ct_helper = git https://github.com/ninenines/ct_helper master

# CI configuration.

dep_ci.erlang.mk = git https://github.com/ninenines/ci.erlang.mk master
DEP_EARLY_PLUGINS = ci.erlang.mk

AUTO_CI_OTP ?= OTP-LATEST-27+
AUTO_CI_WINDOWS ?= OTP-LATEST-27+

include erlang.mk

# Conditional backend macros.

ifeq ($(filter quic,$(CORRAL_DEPS)),quic)
ERLC_OPTS += -D BACKEND_ERLANG_QUIC=1
TEST_ERLC_OPTS += -D BACKEND_ERLANG_QUIC=1
endif

ifeq ($(filter quicer,$(CORRAL_DEPS)),quicer)
ERLC_OPTS += -D BACKEND_QUICER=1
TEST_ERLC_OPTS += -D BACKEND_QUICER=1
endif

# get-msquic.sh keeps an existing checkout and exits when its tag is
# not MSQUIC_VERSION. Drop a mismatched tree before quicer builds.
# MsQuic 2.6 hides new perf counters unless QUIC_API_ENABLE_PREVIEW_FEATURES
# is set before msquic.h. quicer sets that macro in quicer_nif.h, but these
# headers include msquic.h first.
# quicer's c_src is not an Erlang.mk project.
QUICER_PREVIEW_HEADERS = \
	$(DEPS_DIR)/quicer/c_src/quicer_tls.h \
	$(DEPS_DIR)/quicer/c_src/quicer_queue.h \
	$(DEPS_DIR)/quicer/c_src/quicer_owner_queue.h

autopatch-quicer::
	$(verbose) if [ -d $(DEPS_DIR)/quicer/msquic ]; then \
		got=$$(git -C $(DEPS_DIR)/quicer/msquic describe --tags --exact-match 2>/dev/null || echo unknown); \
		if [ "$$got" != "$(MSQUIC_VERSION)" ]; then \
			rm -rf $(DEPS_DIR)/quicer/msquic $(DEPS_DIR)/quicer/c_build $(DEPS_DIR)/quicer/priv/libquicer_nif.so*; \
			rm -f $(ERLANG_MK_TMP)/dep_built/quicer; \
		fi; \
	fi; \
	patched=0; \
	for f in $(QUICER_PREVIEW_HEADERS); do \
		if [ -f $$f ] && ! grep -q QUIC_API_ENABLE_PREVIEW_FEATURES $$f; then \
			script=$$(mktemp) || exit 1; \
			printf '%s\n' \
				'/#include [<"]msquic\.h[>"]/s/.*/#define QUIC_API_ENABLE_PREVIEW_FEATURES 1\' \
				'&/' > $$script \
			&& sed -i.bak -f $$script $$f \
			&& rm -f $$f.bak $$script \
			&& grep -q QUIC_API_ENABLE_PREVIEW_FEATURES $$f \
			|| { rm -f $$script $$f.bak; exit 1; }; \
			patched=1; \
		fi; \
	done; \
	if [ $$patched -eq 1 ]; then \
		rm -rf $(DEPS_DIR)/quicer/c_build/CMakeFiles/quicer_static.dir \
			$(DEPS_DIR)/quicer/c_build/CMakeFiles/quicer_nif.dir \
			$(DEPS_DIR)/quicer/priv/libquicer_nif.so*; \
		rm -f $(ERLANG_MK_TMP)/dep_built/quicer; \
	fi
	$(verbose) printf "%s\n" "all: ;" > $(DEPS_DIR)/quicer/c_src/Makefile.erlang.mk

# The rebar autopatch points C_SRC_DIR at a missing path, and also copies
# the build_nif.sh hook plus a port makefile that compiles every c_src/*.c.
# Drop both so the crypto NIF is never built.
autopatch-quic::
	$(verbose) sed -i.bak -e '/build_nif\.sh/d' -e '/Makefile\.erlang\.mk/d' $(DEPS_DIR)/quic/Makefile
	$(verbose) rm -f $(DEPS_DIR)/quic/Makefile.bak

# Generate certificates for testing.

$(ERLANG_MK_TMP)/certs:
	$(verbose) mkdir -p $@
# Server.
	$(gen_verbose) openssl req -x509 -nodes \
		-days 365 \
		-newkey ec -pkeyopt ec_paramgen_curve:P-256 \
		-subj "/CN=localhost" \
		-addext "subjectAltName = DNS:localhost, IP:127.0.0.1" \
		-keyout $@/server.key \
		-out $@/server.crt \
		2>/dev/null
# Client CA.
	$(verbose) openssl genrsa -out $@/ca.key 4096
	$(verbose) openssl req -x509 -new -nodes -days 3650 \
		-key $@/ca.key \
		-subj "/CN=Test CA" \
		-out $@/ca.crt
# Client.
	$(verbose) openssl req -new -nodes \
		-newkey ec -pkeyopt ec_paramgen_curve:P-256 \
		-subj "/CN=client" \
		-addext "subjectAltName = DNS:client" \
		-addext "extendedKeyUsage = clientAuth" \
		-keyout $@/client.key \
		-out $@/client.csr \
		2>/dev/null
	$(verbose) openssl x509 -req -days 365 \
		-in $@/client.csr \
		-CA $@/ca.crt \
		-CAkey $@/ca.key \
		-CAcreateserial \
		-out $@/client.crt \
		2>/dev/null

test-build:: $(ERLANG_MK_TMP)/certs
