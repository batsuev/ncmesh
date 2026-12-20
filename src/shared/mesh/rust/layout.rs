//! Compare the structs in sys.rs with the compiled C core. Native builds check
//! this in a test. A browser build checks it once when a peer opens, since its
//! 32-bit layout is not covered by that test.
use crate::sys;

pub(crate) fn check() {
    unsafe {
        let state_layout = [
            size_of::<sys::mesh_cookie_keys>(),
            align_of::<sys::mesh_cookie_keys>(),
            size_of::<sys::mesh_rate_bucket>(),
            align_of::<sys::mesh_rate_bucket>(),
            size_of::<sys::mesh_send>(),
            align_of::<sys::mesh_send>(),
            size_of::<sys::mesh_verify>(),
            align_of::<sys::mesh_verify>(),
            size_of::<sys::mesh_slot>(),
            align_of::<sys::mesh_slot>(),
            size_of::<sys::mesh_session>(),
            align_of::<sys::mesh_session>(),
        ];
        for (index, expected) in state_layout.into_iter().enumerate() {
            assert_eq!(
                sys::mesh_ffi_state_layout(index),
                expected,
                "state ABI index {index}"
            );
        }
        assert_eq!(sys::mesh_ffi_state_layout(state_layout.len()), usize::MAX);
        assert_eq!(size_of::<sys::mesh_path>(), sys::mesh_ffi_sizeof_path());
        assert_eq!(align_of::<sys::mesh_path>(), sys::mesh_ffi_alignof_path());

        assert_eq!(size_of::<sys::mesh_data>(), sys::mesh_ffi_sizeof_data());
        assert_eq!(
            std::mem::offset_of!(sys::mesh_data, payload_offset),
            sys::mesh_ffi_data_payload_offset()
        );
        assert_eq!(align_of::<sys::mesh_data>(), sys::mesh_ffi_alignof_data());

        assert_eq!(size_of::<sys::mesh_node>(), sys::mesh_ffi_sizeof_node());
        assert_eq!(align_of::<sys::mesh_node>(), sys::mesh_ffi_alignof_node());

        assert_eq!(size_of::<sys::mesh_link>(), sys::mesh_ffi_sizeof_link());
        assert_eq!(align_of::<sys::mesh_link>(), sys::mesh_ffi_alignof_link());

        assert_eq!(size_of::<sys::mesh_entry>(), sys::mesh_ffi_sizeof_entry());
        assert_eq!(align_of::<sys::mesh_entry>(), sys::mesh_ffi_alignof_entry());

        assert_eq!(
            size_of::<sys::mesh_relay_candidate>(),
            sys::mesh_ffi_sizeof_relay_candidate()
        );
        assert_eq!(
            align_of::<sys::mesh_relay_candidate>(),
            sys::mesh_ffi_alignof_relay_candidate()
        );

        assert_eq!(
            size_of::<sys::mesh_relay_peers>(),
            sys::mesh_ffi_sizeof_relay_peers()
        );
        assert_eq!(
            align_of::<sys::mesh_relay_peers>(),
            sys::mesh_ffi_alignof_relay_peers()
        );

        assert_eq!(
            size_of::<sys::mesh_relay_slot>(),
            sys::mesh_ffi_sizeof_relay_slot()
        );
        assert_eq!(
            align_of::<sys::mesh_relay_slot>(),
            sys::mesh_ffi_alignof_relay_slot()
        );

        assert_eq!(size_of::<sys::mesh_relay>(), sys::mesh_ffi_sizeof_relay());
        assert_eq!(align_of::<sys::mesh_relay>(), sys::mesh_ffi_alignof_relay());

        assert_eq!(
            size_of::<sys::mesh_relay_trunk>(),
            sys::mesh_ffi_sizeof_relay_trunk()
        );
        assert_eq!(
            align_of::<sys::mesh_relay_trunk>(),
            sys::mesh_ffi_alignof_relay_trunk()
        );
        let mut trunk_offs = [0usize; 6];
        sys::mesh_ffi_relay_trunk_offsets(trunk_offs.as_mut_ptr());
        assert_eq!(
            trunk_offs,
            [
                std::mem::offset_of!(sys::mesh_relay_trunk, hop_ttl),
                std::mem::offset_of!(sys::mesh_relay_trunk, inner_len),
                std::mem::offset_of!(sys::mesh_relay_trunk, src_relay),
                std::mem::offset_of!(sys::mesh_relay_trunk, dst_relay),
                std::mem::offset_of!(sys::mesh_relay_trunk, src_slot),
                std::mem::offset_of!(sys::mesh_relay_trunk, dst_slot),
            ]
        );

        let mut node_offs = [0usize; 6];
        sys::mesh_ffi_node_offsets(node_offs.as_mut_ptr());
        assert_eq!(
            node_offs,
            [
                std::mem::offset_of!(sys::mesh_node, node_id),
                std::mem::offset_of!(sys::mesh_node, boot_id),
                std::mem::offset_of!(sys::mesh_node, cookies),
                std::mem::offset_of!(sys::mesh_node, work),
                std::mem::offset_of!(sys::mesh_node, cookie_work),
                std::mem::offset_of!(sys::mesh_node, failures),
            ]
        );

        let mut link_offs = [0usize; 9];
        sys::mesh_ffi_link_offsets(link_offs.as_mut_ptr());
        assert_eq!(
            link_offs,
            [
                std::mem::offset_of!(sys::mesh_link, pair),
                std::mem::offset_of!(sys::mesh_link, local_is_a),
                std::mem::offset_of!(sys::mesh_link, seed),
                std::mem::offset_of!(sys::mesh_link, peer_pk),
                std::mem::offset_of!(sys::mesh_link, path),
                std::mem::offset_of!(sys::mesh_link, active_path),
                std::mem::offset_of!(sys::mesh_link, floor),
                std::mem::offset_of!(sys::mesh_link, session),
                std::mem::offset_of!(sys::mesh_link, resp),
            ]
        );

        let mut relay_offs = [0usize; 8];
        sys::mesh_ffi_relay_offsets(relay_offs.as_mut_ptr());
        assert_eq!(
            relay_offs,
            [
                std::mem::offset_of!(sys::mesh_relay, boot_id),
                std::mem::offset_of!(sys::mesh_relay, cookies),
                std::mem::offset_of!(sys::mesh_relay, work),
                std::mem::offset_of!(sys::mesh_relay, total_pkts),
                std::mem::offset_of!(sys::mesh_relay, total_bytes),
                std::mem::offset_of!(sys::mesh_relay, slot_pkt_cap),
                std::mem::offset_of!(sys::mesh_relay, trace_id),
                std::mem::offset_of!(sys::mesh_relay, trace_transport),
            ]
        );

        let mut slot_offs = [0usize; 9];
        sys::mesh_ffi_relay_slot_offsets(slot_offs.as_mut_ptr());
        assert_eq!(
            slot_offs,
            [
                std::mem::offset_of!(sys::mesh_relay_slot, active),
                std::mem::offset_of!(sys::mesh_relay_slot, expires),
                std::mem::offset_of!(sys::mesh_relay_slot, ip),
                std::mem::offset_of!(sys::mesh_relay_slot, circuit_id),
                std::mem::offset_of!(sys::mesh_relay_slot, token),
                std::mem::offset_of!(sys::mesh_relay_slot, node_id),
                std::mem::offset_of!(sys::mesh_relay_slot, fwd_pkts),
                std::mem::offset_of!(sys::mesh_relay_slot, fwd_bytes),
                std::mem::offset_of!(sys::mesh_relay_slot, report_path),
            ]
        );

        assert_eq!(
            size_of::<sys::mesh_stream_header>(),
            sys::mesh_ffi_sizeof_stream_header()
        );
        assert_eq!(
            align_of::<sys::mesh_stream_header>(),
            sys::mesh_ffi_alignof_stream_header()
        );
        let mut sh_offs = [0usize; 8];
        sys::mesh_ffi_stream_header_offsets(sh_offs.as_mut_ptr());
        assert_eq!(
            sh_offs,
            [
                std::mem::offset_of!(sys::mesh_stream_header, flags),
                std::mem::offset_of!(sys::mesh_stream_header, port),
                std::mem::offset_of!(sys::mesh_stream_header, stream_id),
                std::mem::offset_of!(sys::mesh_stream_header, seq),
                std::mem::offset_of!(sys::mesh_stream_header, ack_next),
                std::mem::offset_of!(sys::mesh_stream_header, sack_bits),
                std::mem::offset_of!(sys::mesh_stream_header, rwnd_segs),
                std::mem::offset_of!(sys::mesh_stream_header, payload_len),
            ]
        );
    }
}
