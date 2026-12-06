import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from allowed_signers_check import SK_ECDSA_P256, SK_ED25519, lint, timestamp, match_pattern_list, pattern_lists_overlap, pattern_subsumes, parse_options, ParseError

KEY = 'AAAAC3NzaC1lZDI1NTE5AAAAIAESIzRFVmd4iZqrvM3e7wARIjNEVWZ3iJmqu8zd7v8Q'
# Security-key lines live here, not in samples/, because the keytype names end in an
# @openssh.com suffix that the export leak scanner reads as an email address.
SK_LINES = (
    'user@example namespaces="git" ' + SK_ED25519 + ' AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAcYKTpLXG1+j6CxwtPk9QYXKDlKW2x9jp+wwdLj9AUW',
    'user@example namespaces="git" ' + SK_ECDSA_P256 + ' AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAgCBkqO0xdbn+QobLD1OX2BxgpOktcbX6PoLHC0+T1Bhc=',
)
K = 'ssh-ed25519 ' + KEY

def line(options='namespaces="git"', principal='user@example', key=K):
    return f'{principal} {options} {key}\n'

def cli(*args):
    return subprocess.run([sys.executable, '-B', '-m', 'allowed_signers_check', *args], capture_output=True, text=True)

class LinterTests(unittest.TestCase):
    def rules(self, text, **kwargs):
        return [x.split(': ', 3)[2] for x in lint(text, **kwargs)]
    def check_cli_error(self, *args):
        result = cli(*args)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, '')
        self.assertEqual(len(result.stderr.splitlines()), 1)
        self.assertTrue(result.stderr.startswith('error: '))
    def check_sample(self, name, *args):
        result = cli('samples/' + name + '.allowed_signers', *args)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, Path('samples/' + name + '.expected').read_text())
        self.assertEqual(result.stderr, '')
    def test_cli_clean_sample_exits_zero(self):
        r = cli('samples/clean.allowed_signers', '--at', '202612011230Z'); self.assertEqual((r.returncode, r.stdout, r.stderr), (0, '', ''))
    def test_cli_errors_sample_exits_one_with_expected_output(self): self.check_sample('errors')
    def test_cli_warnings_sample_exits_one_with_expected_output(self): self.check_sample('warnings', '--at', '20261205000000Z')
    def test_cli_shadowed_sample_exits_one_with_expected_output(self): self.check_sample('shadowed')
    def test_cli_missing_file_argument_exits_two(self): self.check_cli_error()
    def test_cli_extra_positional_argument_exits_two(self): self.check_cli_error('a', 'b')
    def test_cli_unknown_flag_and_equals_syntax_exit_two(self):
        for arg in ('-h', '--help', '--namespace=git', '--other'): self.check_cli_error(arg)
    def test_cli_duplicate_flags_exit_two(self):
        for flag, value in (('--namespace','git'),('--at','20261201Z'),('--local-offset','+00:00')): self.check_cli_error('samples/clean.allowed_signers', flag, value, flag, value)
    def test_cli_missing_value_for_namespace_at_and_local_offset_exit_two(self):
        for flag in ('--namespace','--at','--local-offset'): self.check_cli_error('samples/clean.allowed_signers', flag)
    def test_cli_invalid_namespace_at_and_local_offset_values_exit_two(self):
        for flag, value in (('--namespace',''),('--namespace','a b'),('--namespace','a\x7fb'),('--at','19700101Z'),('--at','20261201'),('--local-offset','+24:00'),('--local-offset','01:00')): self.check_cli_error('samples/clean.allowed_signers', flag, value)
    def test_cli_nonexistent_path_directory_and_invalid_utf8_exit_two(self):
        for path in ('samples/missing', 'samples'): self.check_cli_error(path)
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / 'invalid_utf8.bin'
            bad.write_bytes(b'user@example ssh-ed25519 \xff\xfe\n')
            self.check_cli_error(str(bad))
    def test_cli_file_before_and_after_flags(self):
        self.assertEqual(cli('--namespace','git','samples/clean.allowed_signers').returncode, 0)
        self.assertEqual(cli('samples/clean.allowed_signers','--local-offset','-05:00').returncode, 0)
    def test_blank_and_comment_lines_with_leading_spaces_ignored(self): self.assertEqual(lint(' \t# hi\r\n\t\r'), [])
    def test_all_seven_allowed_keytypes_accepted_with_trailing_comments(self):
        lines = [s for s in Path('samples/clean.allowed_signers').read_text().splitlines() if s and not s.startswith('#')]
        self.assertEqual(len(lines), 5)
        lines += SK_LINES
        self.assertEqual(len({l.split()[2] for l in lines}), 7)
        for key_line in lines:
            self.assertEqual(lint(key_line + ' trailing comment\n'), [])
    def test_control_character_and_nul_emit_line_shape(self):
        for c in ('\x00','\x01','\x7f'): self.assertEqual(self.rules(line()+c), ['line-shape'])
    def test_missing_key_variants_emit_missing_key(self):
        for s in ('user','user ssh-ed25519'): self.assertEqual(self.rules(s), ['missing-key'])
    def test_ssh_dss_emits_removed_keytype_and_stops_key_checks(self):
        self.assertEqual(self.rules('u ssh-dss !!!!'), ['removed-keytype']); self.assertEqual(self.rules('u ssh-dss'), ['missing-key'])
    def test_unsupported_keytype_emits_line_shape(self): self.assertEqual(self.rules('u ssh-unknown AAAA'), ['line-shape'])
    def test_invalid_and_noncanonical_base64_emit_line_shape(self):
        for blob in ('!!!!','AB==','AAAA='): self.assertEqual(self.rules('u ssh-ed25519 '+blob), ['line-shape'])
    def test_truncated_ssh_wire_header_emits_line_shape(self):
        for blob in ('AA==','AAAAEHNob3J0','AAAAAA=='): self.assertEqual(self.rules('u ssh-ed25519 '+blob), ['line-shape'])
    def test_key_type_mismatch_emits_key_type_mismatch(self): self.assertEqual(self.rules('u ssh-rsa '+KEY), ['key-type-mismatch'])
    def test_case_insensitive_options_and_duplicate_cert_authority_allowed(self): self.assertEqual(self.rules(line('CERT-AUTHORITY,cert-authority,NAMESPACES="git"')), [])
    def test_unknown_option_namespace_typo_leading_doubled_comma_and_flag_value(self):
        for opt in ('namespace="git"',',cert-authority','cert-authority,,namespaces="git"','cert-authority="1"','namespaces="git"foo'): self.assertEqual(self.rules(line(opt)), ['unknown-option'])
    def test_missing_start_quote_and_missing_end_quote_with_backslash_rules(self):
        self.assertEqual(self.rules(line('namespaces=git')), ['missing-start-quote'])
        self.assertEqual(self.rules('u namespaces="git\\"'), ['missing-end-quote'])
        self.assertEqual(parse_options('namespaces="a\\x\\"b"').namespaces, 'a\\x"b')
    def test_duplicate_option_namespaces_valid_after_and_valid_before(self):
        for opt in ('namespaces="git"','valid-after="20261201Z"','valid-before="20261201Z"'): self.assertEqual(self.rules(line(opt+','+opt)), ['duplicate-option'])
    def test_unexpected_end_trailing_comma(self): self.assertEqual(self.rules(line('cert-authority,')), ['unexpected-end'])
    def test_timestamp_named_values_and_case_insensitive_utc_suffix(self):
        for value, expected in [('20261201Z',1796083200),('202612011230Z',1796128200),('20261201123045utc',1796128245)]: self.assertEqual(timestamp(value)[0], expected)
    def test_timestamp_rejects_10_digits_epoch_zero_pre_1970_bad_date_and_spaces(self):
        for value in ('2026120112Z','19700101Z','19691231Z','20260230Z',' 20261201Z','２０２６１２０１Z'):
            with self.assertRaises(ValueError): timestamp(value)
    def test_timestamp_local_offset_near_epoch_and_mixed_inverted_validity(self):
        with self.assertRaises(ValueError): timestamp('19700101', 3600)
        self.assertEqual(timestamp('19700101', -18000)[0], 18000)
        self.assertEqual(self.rules(line('valid-after="20261201",valid-before="20261201Z"'), offset=-3600), ['inverted-validity'])
    def test_inverted_validity_equal_and_before(self):
        for before in ('20261201Z','20261130Z'): self.assertEqual(self.rules(line('valid-after="20261201Z",valid-before="'+before+'"')), ['inverted-validity'])
    def test_principals_uppercase_negation_only_and_empty_pattern_variants(self):
        self.assertEqual(self.rules(line(principal='!A,!')), ['negation-only','empty-pattern','uppercase-principal'])
        for p in (',a','a,','a,,b','!'): self.assertIn('empty-pattern', self.rules(line(principal=p)))
    def test_ca_trusts_everyone_star_and_star_at_star(self):
        for p in ('*','*@*'): self.assertIn('ca-trusts-everyone', self.rules(line('cert-authority,namespaces="git"',p)))
    def test_match_pattern_list_wildcards_negation_wins_and_literal_brackets(self):
        self.assertEqual(match_pattern_list('git','*,!git'), -1); self.assertEqual(match_pattern_list('git','g?t,'), 1); self.assertEqual(match_pattern_list('a','[a]'), 0); self.assertEqual(match_pattern_list('[a]','[a]'), 1); self.assertEqual(match_pattern_list('', ''), 0)
        self.assertEqual(match_pattern_list('', ',x'), 1)
        self.assertEqual(match_pattern_list('', 'x,,y'), 1)
        self.assertEqual(match_pattern_list('', 'x,'), 0)
        self.assertEqual(match_pattern_list('', ','), 1)
    def test_intent_any_namespace_and_namespace_excludes_and_empty_namespaces(self):
        self.assertEqual(self.rules(line('')), ['any-namespace'])
        for opt in ('namespaces="file,!git"','namespaces=""'): self.assertEqual(self.rules(line(opt)), ['namespace-excludes'])
    def test_intent_zone_less_time_not_yet_valid_expired_and_boundary_seconds(self):
        opt='namespaces="git",valid-after="20261201",valid-before="20261202"'; a=timestamp('20261201Z')[0]; b=timestamp('20261202Z')[0]
        self.assertEqual(self.rules(line(opt), at=a-1), ['zone-less-time','zone-less-time','not-yet-valid'])
        self.assertEqual(self.rules(line(opt), at=b+1), ['zone-less-time','zone-less-time','expired'])
        for at in (a,b): self.assertEqual(self.rules(line(opt), at=at), ['zone-less-time','zone-less-time'])
    def test_intent_local_offset_shifts_at_comparison(self):
        self.assertEqual(self.rules(line('namespaces="git",valid-after="20261201"'), at=timestamp('20261201Z')[0], offset=-3600), ['zone-less-time','not-yet-valid'])
    def test_skipped_lines_omit_intent_ca_and_shadowed(self):
        self.assertEqual(self.rules(line('cert-authority,namespaces="git"','*','ssh-ed25519 !!!!')), ['line-shape'])
    def test_shadowed_namespaces_and_valid_and_wildcard_overlap(self):
        s=line('', '*.example.com')+line('namespaces="git",valid-after="20261201Z"','a.example.com'); self.assertEqual(self.rules(s), ['any-namespace','shadowed'])
        self.assertTrue(pattern_lists_overlap('a*','a?'))
        principal = 'a' * 600
        self.assertEqual(self.rules(line('', principal) + line('namespaces="git"', principal)), ['any-namespace', 'shadowed'])
        self.assertTrue(pattern_subsumes('?' * 600, 'a' * 600))
        self.assertFalse(pattern_subsumes('?' * 600, 'a' * 599 + '*'))
    def test_not_shadowed_disjoint_namespaces_negated_principal_ca_mismatch_and_split_valid(self):
        self.assertFalse(pattern_lists_overlap('*,!a','a'))
        self.assertFalse(pattern_lists_overlap('file','git'))
        s=line('namespaces="git",valid-after="20261201Z"')+line('namespaces="git",valid-before="20261205Z"'); self.assertNotIn('shadowed', self.rules(s))
        s=line('cert-authority,namespaces="git"')+line('namespaces="git",valid-after="20261201Z"'); self.assertNotIn('shadowed', self.rules(s))

if __name__ == '__main__': unittest.main()
