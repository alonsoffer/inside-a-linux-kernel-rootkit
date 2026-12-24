/*
 * Chapter 21: static triage rules for kernel module files (.ko) related to
 * the Singularity source analysed in this book. Every string below appears
 * in the source at commit 3a28882. They are triage aids, not verdicts:
 *
 *  - Anyone rebuilding the source can change the identity strings and the
 *    hiding patterns, so a miss does not clear a file.
 *  - Each behavioural string alone is benign; the combination is not.
 *
 * Scan module files on disk, unpacked initramfs images, or modules carved
 * from a memory image taken outside the guest.
 */

rule Singularity_LKM_Identity_Strings
{
    meta:
        description = "Module-info and default pattern strings from the Singularity source"
        reference   = "Chapters 5, 12, 15, 21"
        confidence  = "high when two or more match"
    strings:
        $a1 = "MatheuZSecurity" ascii
        $a2 = "Rootkit Researchers" ascii
        $a3 = "obliviate" ascii
        $a4 = "zer0t" ascii
        $a5 = "matheuz" ascii
        $a6 = "ByteKick" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 8MB and 2 of ($a*)
}

rule Singularity_LKM_Behavioural_Strings
{
    meta:
        description = "Kernel symbol names the module resolves or hooks, and its shell template"
        reference   = "Chapters 8-20"
        confidence  = "medium; tune the counts on your own module set"
    strings:
        $s_taint   = "tainted_mask" ascii
        $s_modtree = "mod_tree_remove" ascii
        $s_selinux = "selinux_state" ascii
        $s_lkrg1   = "p_ed_enforce_validation" ascii
        $s_lkrg2   = "p_ed_validate_current" ascii
        $s_lkrg3   = "p_ro" ascii fullword
        $s_mc      = "copy_mc_to_kernel" ascii
        $s_tp1     = "__tracepoint_sched_process_fork" ascii
        $s_tp2     = "tracepoint_probe_register" ascii
        $s_bpf1    = "bpf_ringbuf_discard" ascii
        $s_bpf2    = "bpf_map_get_curr_or_next" ascii
        $s_bpf3    = "bpf_iter_run_prog" ascii
        $s_tcp     = "tcp4_seq_show" ascii
        $s_pkt     = "tpacket_rcv" ascii
        $s_icmp    = "icmp_rcv" ascii fullword
        $s_audit   = "audit_log_start" ascii
        $s_ts      = "taskstats_user_cmd" ascii
        $s_sysrq   = "print_task.isra.0" ascii
        $s_syslog  = "do_syslog" ascii fullword
        $s_getd    = "__x64_sys_getdents64" ascii
        $s_selfdef = "walk_system_ram_res" ascii
        $t_devtcp  = "/dev/tcp/" ascii
        $t_kworker = "[kworker/0:1]" ascii
        $t_kill59  = "kill -59" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 8MB and
        (
            ( $t_devtcp and $t_kworker ) or
            ( 8 of ($s_*) ) or
            ( $t_kill59 and 4 of ($s_*) )
        )
}
