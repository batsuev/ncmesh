# mesh: secure peer-to-peer link (R2 session profile).
#
#   make lib     static and shared libraries
#   make awslc   build AWS-LC, needed by lib and test
#   make test    executable tests against known answers
#   make test-wasm  the same tests as WebAssembly under Node
#   make prove   Frama-C/WP proofs of every contract plus runtime-error guards
#   make smoke   the same, plus checks that no contract is proved vacuously
#   make symbolic  Tamarin proofs of the protocol models in proofs/
#
# Nothing here writes to /tmp: every tool gets a TMPDIR under build/.

BUILD := build
# SRC is the WP verification scope. BACKEND is the trusted glue to libcrypto and is not.
SRC := src/control.c src/bytes.c src/tuple.c src/wire.c src/flight.c src/keys.c src/handshake.c src/state.c src/session.c src/admission.c src/link.c src/hub.c src/relay.c src/enroll.c src/stream.c
BACKEND := src/backend_awslc.c
HDR := src/control.h src/pb.h src/packets.h $(wildcard gremlin/*.h) include/mesh/mesh.h include/mesh/crypto.h src/internal.h

# The backend needs AWS-LC. `make awslc` builds it
# from the source that cargo already downloaded for aws-lc-sys; or point
# CRYPTO_CFLAGS and CRYPTO_LIBS at another build.
AWSLC_SRC ?= $(lastword $(sort $(wildcard $(or $(CARGO_HOME),$(HOME)/.cargo)/registry/src/*/aws-lc-sys-0.47.0/aws-lc)))
AWSLC := $(BUILD)/awslc
CRYPTO_CFLAGS ?= -I$(AWSLC_SRC)/include
CRYPTO_LIBS ?= $(AWSLC)/crypto/libcrypto.a -lpthread

export TMPDIR := $(abspath $(BUILD))/tmp

CC ?= cc
CFLAGS := -std=c11 -O2 -fPIC -Iinclude -Wall -Wextra -Wpedantic -Wconversion \
	-Wshadow -Wstrict-prototypes -Werror

# TIP runs the generated induction strategies for repeated protobuf fields.
WP_PROVERS ?= alt-ergo,z3,cvc5,tip
WP_TIMEOUT ?= 60
WP_PAR ?= 6
# Restrict a run to some functions while iterating: make prove WP_FCT=f,g
WP_FCT ?=
WP_EXTRA ?=

.PHONY: all lib awslc test test-asan test-wasm demo prove smoke prove-relay-reports prove-trunk symbolic clean

all: lib

$(BUILD)/tmp:
	mkdir -p $@

awslc: $(AWSLC)/crypto/libcrypto.a

$(AWSLC)/crypto/libcrypto.a: | $(BUILD)/tmp
	@test -n "$(AWSLC_SRC)" || { echo "AWS-LC source not found; set AWSLC_SRC"; exit 1; }
	cmake -GNinja -S $(AWSLC_SRC) -B $(AWSLC) -DBUILD_TESTING=OFF \
		-DBUILD_TOOL=OFF -DBUILD_LIBSSL=OFF -DCMAKE_BUILD_TYPE=Release \
		-DDISABLE_GO=ON -DDISABLE_PERL=ON -DCMAKE_POSITION_INDEPENDENT_CODE=ON
	ninja -C $(AWSLC) crypto

lib: $(BUILD)/libmesh.a $(BUILD)/libmesh.so

$(BUILD)/libmesh.so: $(SRC) $(BACKEND) $(HDR) $(AWSLC)/crypto/libcrypto.a | $(BUILD)/tmp
	$(CC) $(CFLAGS) $(CRYPTO_CFLAGS) -shared -o $@ $(SRC) $(BACKEND) $(CRYPTO_LIBS)

$(BUILD)/libmesh.a: $(SRC) $(BACKEND) $(HDR) $(AWSLC)/crypto/libcrypto.a | $(BUILD)/tmp
	mkdir -p $(BUILD)/obj
	for f in $(SRC) $(BACKEND); do \
		$(CC) $(CFLAGS) $(CRYPTO_CFLAGS) -c $$f -o $(BUILD)/obj/$$(basename $$f .c).o || exit 1; \
	done
	ar rcs $@ $(BUILD)/obj/*.o

# Undefined behaviour traps instead of continuing.
test: $(SRC) $(BACKEND) $(HDR) tests/test_mesh.c $(if $(findstring $(AWSLC)/crypto/libcrypto.a,$(CRYPTO_LIBS)),$(AWSLC)/crypto/libcrypto.a) | $(BUILD)/tmp
	$(CC) $(CFLAGS) $(CRYPTO_CFLAGS) -O1 -g -fsanitize=undefined \
		-fsanitize-undefined-trap-on-error -o $(BUILD)/test_mesh \
		tests/test_mesh.c $(SRC) $(BACKEND) $(CRYPTO_LIBS)
	$(BUILD)/test_mesh

# AddressSanitizer + UndefinedBehaviorSanitizer suite.
test-asan: $(SRC) $(BACKEND) $(HDR) tests/test_mesh.c $(if $(findstring $(AWSLC)/crypto/libcrypto.a,$(CRYPTO_LIBS)),$(AWSLC)/crypto/libcrypto.a) | $(BUILD)/tmp
	$(CC) $(CFLAGS) $(CRYPTO_CFLAGS) -O1 -g -fno-omit-frame-pointer \
		-fsanitize=address,undefined -fno-sanitize-recover=all \
		-o $(BUILD)/test_mesh_asan \
		tests/test_mesh.c $(SRC) $(BACKEND) $(CRYPTO_LIBS)
	ASAN_OPTIONS=detect_leaks=1 $(BUILD)/test_mesh_asan

# The same suite on src/backend_wasm.c, which browsers use. Keep WASM_AWSLC in
# sync with build.rs.
WASM_CC ?= clang
WASM_LD ?= wasm-ld
WASM_AWSLC := fipsmodule/ml_kem/ml_kem fipsmodule/ml_dsa/ml_dsa fipsmodule/sha/keccak1600 \
	fipsmodule/sha/sha3 fipsmodule/sha/sha512 chacha/chacha poly1305/poly1305
WASM_CFLAGS := --target=wasm32-unknown-unknown -std=c11 -O2 -isystem wasm/include -Iinclude \
	-isystem $(AWSLC_SRC)/include -isystem $(AWSLC_SRC) -DOPENSSL_NO_ASM \
	-DOPENSSL_NO_THREADS_CORRUPT_MEMORY_AND_LEAK_SECRETS_IF_THREADED
WASM_OUT := $(BUILD)/wasm

test-wasm: | $(BUILD)/tmp
	rm -rf $(WASM_OUT) && mkdir -p $(WASM_OUT)
	set -e; for f in $(SRC) src/backend_wasm.c; do \
		$(WASM_CC) $(WASM_CFLAGS) -Wall -Wextra -Wconversion -Werror -c $$f -o $(WASM_OUT)/$$(basename $$f .c).o; \
	done
	set -e; for f in $(WASM_AWSLC); do \
		$(WASM_CC) $(WASM_CFLAGS) -include $(AWSLC_SRC)/crypto/fipsmodule/service_indicator/internal.h \
			-c $(AWSLC_SRC)/crypto/$$f.c -o $(WASM_OUT)/awslc_$$(basename $$f).o; \
	done
	$(WASM_CC) $(WASM_CFLAGS) -c tests/test_mesh.c -o $(WASM_OUT)/test_mesh.o
	$(WASM_CC) $(WASM_CFLAGS) -fno-builtin -c tests/wasm_host.c -o $(WASM_OUT)/wasm_host.o
	$(WASM_LD) --no-entry --export=main --allow-undefined -z stack-size=1048576 \
		-o $(WASM_OUT)/test_mesh.wasm $(WASM_OUT)/*.o
	node tests/wasm_run.mjs $(WASM_OUT)/test_mesh.wasm
	$(WASM_CC) $(WASM_CFLAGS) -Wall -Wextra -Wconversion -Werror \
		-c tests/wasm_crypto_parity.c -o $(WASM_OUT)/wasm_crypto_parity.o
	$(WASM_LD) --no-entry --allow-undefined -z stack-size=1048576 \
		--export=p_buf --export=p_buf_len --export=p_sha384 --export=p_sha384_2 \
		--export=p_hmac_sha384 --export=p_aead_seal --export=p_aead_open \
		--export=p_equal --export=p_wipe --export=p_random \
		--export=p_kem_keygen --export=p_kem_identity --export=p_kem_encaps \
		--export=p_kem_decaps --export=p_sign_public_key --export=p_sign --export=p_verify \
		-o $(WASM_OUT)/crypto_parity.wasm \
		$(WASM_OUT)/backend_wasm.o $(WASM_OUT)/awslc_*.o $(WASM_OUT)/wasm_host.o \
		$(WASM_OUT)/wasm_crypto_parity.o
	MESH_WASM_CRYPTO=$(WASM_OUT)/crypto_parity.wasm node --test tests/wasm_crypto_parity.mjs

# First: three processes on loopback connect all three pairs on one socket
# each, migrate one peer's UDP port mid-session, and exchange messages.
# Second: two processes with no initial peer address discover each other and
# bootstrap through an untrusted UDP relay, then upgrade to direct UDP.
DEMO_PORT_A ?= 47611
DEMO_PORT_B ?= 47612
DEMO_PORT_C ?= 47613
DEMO_PORT_RELAY ?= 47614
DEMO_PORT_D ?= 47615
DEMO_PORT_E ?= 47616

$(BUILD)/mesh-demo: $(SRC) $(BACKEND) $(HDR) tools/mesh-demo.c $(AWSLC)/crypto/libcrypto.a | $(BUILD)/tmp
	$(CC) $(CFLAGS) $(CRYPTO_CFLAGS) -o $@ tools/mesh-demo.c $(SRC) $(BACKEND) $(CRYPTO_LIBS)

demo: $(BUILD)/mesh-demo
	rm -rf $(BUILD)/demo && mkdir -p $(BUILD)/demo
	cd $(BUILD)/demo && ../mesh-demo keygen one && ../mesh-demo keygen two && ../mesh-demo keygen three
	cd $(BUILD)/demo && { ../mesh-demo run --roam one $(DEMO_PORT_A) two.contact@127.0.0.1:$(DEMO_PORT_B) three.contact@127.0.0.1:$(DEMO_PORT_C) & p1=$$!; \
		../mesh-demo run --wait-roam two $(DEMO_PORT_B) one.contact@127.0.0.1:$(DEMO_PORT_A) three.contact@127.0.0.1:$(DEMO_PORT_C) & p2=$$!; \
		../mesh-demo run --wait-roam three $(DEMO_PORT_C) one.contact@127.0.0.1:$(DEMO_PORT_A) two.contact@127.0.0.1:$(DEMO_PORT_B); s3=$$?; \
		wait $$p1; s1=$$?; wait $$p2; s2=$$?; [ $$s1 -eq 0 ] && [ $$s2 -eq 0 ] && [ $$s3 -eq 0 ]; }
	cd $(BUILD)/demo && ../mesh-demo keygen alpha && ../mesh-demo keygen beta
	cd $(BUILD)/demo && { ../mesh-demo relay $(DEMO_PORT_RELAY) 15 & pr=$$!; \
		../mesh-demo run --relay 127.0.0.1:$(DEMO_PORT_RELAY) alpha $(DEMO_PORT_D) beta.contact & pa=$$!; \
		../mesh-demo run --relay 127.0.0.1:$(DEMO_PORT_RELAY) beta $(DEMO_PORT_E) alpha.contact; sb=$$?; \
		wait $$pa; sa=$$?; kill $$pr 2>/dev/null || true; wait $$pr 2>/dev/null || true; \
		[ $$sa -eq 0 ] && [ $$sb -eq 0 ]; }

prove: | $(BUILD)/tmp
	@# Include each generated ACSL strategy exactly once across the C core.
	@for file in $(SRC); do echo "#include \"../$$file\""; done > $(BUILD)/proof.c
	frama-c -cpp-extra-args="-Iinclude" $(BUILD)/proof.c \
		-warn-unsigned-overflow -warn-unsigned-downcast \
		-wp $(WP_EXTRA) $(if $(WP_FCT),-wp-fct $(WP_FCT)) -wp-rte -wp-prover $(WP_PROVERS) -wp-timeout $(WP_TIMEOUT) \
		-wp-par $(WP_PAR) -wp-out $(BUILD)/wp -wp-session $(BUILD)/wp-session \
		-wp-cache update -wp-cache-dir $(BUILD)/wp-cache \
		-wp-status -then -report -report-no-proven \
		| tee $(BUILD)/prove.log
	@grep -q "^\[wp\] Proved goals:" $(BUILD)/prove.log
	@! grep -qE "^ +To be validated:|^ +(Unknown|Timeout|Failed|Invalid|Alarms?):" \
		$(BUILD)/prove.log || { echo "PROOF INCOMPLETE"; exit 1; }

smoke:
	$(MAKE) prove WP_EXTRA=-wp-smoke-tests

# Check the single-child envelopes, relay report controls and C entry points.
# The shared packet reader contract is generated for every Packet child.
report_readers = $(shell sed -n 's/^static inline bool \(packet_read_[[:alnum:]_]*\).*/\1/p' src/packets.h)
report_functions = $(report_readers) packet_size packet_single pb_equal \
    read_bind read_challenge relay_write_bind packet_write_Bind packet_write_Forward \
    mesh_relay_bind_request_reports mesh_relay_bind_encode mesh_relay_bind_nonce \
    mesh_relay_slot_clear mesh_relay_slots_init mesh_relay_init \
    mesh_relay_datagram_kind mesh_relay_receive mesh_relay_cookie_tag \
    mesh_relay_cookie_verify mesh_relay_on_bind mesh_relay_write_peers \
    mesh_relay_trace_type mesh_relay_trace_record mesh_relay_write_forward \
    mesh_relay_forward_wrap_ttl mesh_relay_on_forward valid_inner \
    mesh_control_overhead mesh_record_read mesh_pb_read_Bind mesh_pb_write_Bind \
    mesh_pb_read_Forward mesh_pb_write_Forward mesh_pb_read_Trunk mesh_pb_write_Trunk
comma := ,
space := $(subst ,, )

prove-relay-reports:
	$(MAKE) prove WP_FCT="$(subst $(space),$(comma),$(strip $(report_functions)))" \
	    WP_EXTRA="-wp-smoke-tests -wp-split-conj -wp-report-json $(BUILD)/relay-reports.json"

# Prove the hop envelope and the exact single-child Trunk framing.
trunk_functions = packet_read_Trunk packet_write_Trunk mesh_relay_trunk_encode \
    mesh_relay_trunk_decode mesh_relay_trunk_step mesh_pb_read_Authenticated \
    mesh_pb_write_Authenticated mesh_pb_read_Control mesh_pb_write_Control packet_read_Authenticated

prove-trunk:
	$(MAKE) prove WP_FCT="$(subst $(space),$(comma),$(strip $(trunk_functions)))" \
	    WP_EXTRA="-wp-smoke-tests -wp-split-conj"

# Needs tamarin-prover 1.12 and maude 3.5 on PATH. A lemma that is falsified
# or left unfinished fails the build.
TAMARIN ?= tamarin-prover
TAMARIN_RTS ?= -N8 -M16G
TAMARIN_DERIV_TIMEOUT ?= 90
SYMBOLIC_MODELS ?= handshake path relay handover lifecycle enroll introduction stream observations federation trunk neighbor

symbolic: | $(BUILD)/tmp
	@: > $(BUILD)/symbolic.log
	for m in $(SYMBOLIC_MODELS); do \
		$(TAMARIN) --quit-on-warning --stop-on-trace=SEQDFS --derivcheck-timeout=$(TAMARIN_DERIV_TIMEOUT) --prove proofs/$$m.spthy \
			--output=$(BUILD)/$$m.proof.spthy +RTS $(TAMARIN_RTS) -RTS \
			> $(BUILD)/$$m.symbolic.log 2>&1 || { cat $(BUILD)/$$m.symbolic.log; exit 1; }; \
		cat $(BUILD)/$$m.symbolic.log >> $(BUILD)/symbolic.log; \
		sed -n '/summary of summaries/,$$p' $(BUILD)/$$m.symbolic.log; \
		grep -q "verified" $(BUILD)/$$m.symbolic.log || exit 1; \
		! grep -q "falsified" $(BUILD)/$$m.symbolic.log || { echo "SYMBOLIC PROPERTY FALSIFIED"; exit 1; }; \
		! grep -qE "analysis incomplete|wellformedness check failed" \
			$(BUILD)/$$m.symbolic.log || { echo "SYMBOLIC PROOF INCOMPLETE"; exit 1; }; \
		required=""; witnesses=""; \
		case "$$m" in \
			neighbor) required="bound_listener_and_cookie single_context_per_attempt installation_requires_fresh_key_confirmation different_path_requires_expiry own_dial_yields_only_to_a_confirmed_lower_id simultaneous_dials_never_both_yield"; \
				witnesses="distinct_relays_authenticate confirmation_can_coexist_with_a_different_live_path confirmed_failover_succeeds_after_expiry own_dial_can_yield_without_expiry" ;; \
			enroll) required="public_probe_does_not_authorize_another_peer public_id_alone_cannot_enroll private_contact_key_requires_disclosure verified_push_requires_contact enrollment_authenticates_authorized_caller stored_pin_matches_sealed_contact"; \
				witnesses="honest_enrollment_and_session enroll_probe_is_public private_address_pairs_two_callers saved_two_key_contact_can_reconnect" ;; \
			introduction) required="sealed_introduction_origin introduction_key_secrecy caller_key_confidential_in_introduction caller_encryption_key_confidential private_share_stays_private"; \
				witnesses="private_introduction_completes public_keys_reconstruct_contact" ;; \
			handshake) required="session_root_secrecy directional_traffic_key_secrecy verification_key_not_sent encapsulation_key_not_sent fresh_encapsulation_per_session"; \
				witnesses="honest_run_exists control_late_decryption_key_loss" ;; \
			handover) required="token_secrecy token_issued_before_move handover_requires_new_path_return_routability off_path_attacker_cannot_hijack_circuit stale_token_cannot_pull_circuit_back old_network_observer_cannot_hijack_after_clean_handover released_token_cannot_be_handed_over"; \
				witnesses="handover_preserves_circuit_and_rotates_token udp_retry_after_lost_peers_recovers_rotated_token control_on_path_observer_can_hijack_before_rotation" ;; \
		esac; \
		for lemma in $$required; do \
			grep -Eq "^[[:space:]]*$$lemma \(all-traces\): verified" $(BUILD)/$$m.symbolic.log || \
				{ echo "Missing verified property $$lemma"; exit 1; }; \
		done; \
		for lemma in $$witnesses; do \
			grep -Eq "^[[:space:]]*$$lemma \(exists-trace\): verified" $(BUILD)/$$m.symbolic.log || \
				{ echo "Missing verified witness $$lemma"; exit 1; }; \
		done; \
	done

clean:
	rm -rf $(BUILD)
