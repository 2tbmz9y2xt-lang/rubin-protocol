from __future__ import annotations

import json
import os
import shutil
import subprocess  # nosec B404
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PY_CHECKER = REPO_ROOT / "tools" / "check_section_hashes.py"
MJS_CHECKER = REPO_ROOT / "scripts" / "check-section-hashes.mjs"
SRC = "spec/RUBIN_L1_CANONICAL.md"
KEY = "sec"
HEADING = "## 1. Sec"

# Literal SHA3-256 digests of the expected section text, computed once
# outside the checkers (hashlib.sha3_256 over the hand-written section).
A3_DIGEST = "abc0a32b93ce28eb4da267819ca233796bbe6c09d5f379acd09fa47aa4478620"
A3_SECTION = "## 1. Sec\n\nRULE A\n\n```bash\n# comment\n```\n\nRULE B\n"
LINES_DIGEST = "4eeac3efc09809487d12f88d10a0e16ac56c91f0259398b190ca5393edfceafc"
PIN_PY_DIGEST = "d3bbca83c961f540039d7be4c44bccbfe8c82449753cfe2a06633353873e6750"
PIN_MJS_DIGEST = "28fa3c26dc310b800fad5d4beda447d02418891f0cd001b059c71d6ef2126cba"
NEXT = "\n## 2. Next\n\nafter\n"
INTRO = "## 1. Sec\n\nintro\n\n"
TAIL = "\n\nRULE B\n" + NEXT

# name -> (fenced body inside the hashed section, literal digest)
CORPUS = {
    "A4a_tilde_opener_with_backtick_info": (
        "~~~ info`x\n# comment\n~~~~",
        "720419b48a132a2441c5b1436c2657c3c0e45d99033906ce1d1505eb86fd629c",
    ),
    "A4b_indented_opener_and_closer": (
        "   ```\n# comment\n   ```",
        "a521b03e2e4fb2d6098e47fb8978dbe78302c4d24107abcf5badad214c202442",
    ),
    "A4c_closer_trailing_space_tab": (
        "```\n# comment\n```  \t",
        "7430fdb3f1e7939154bdb219a0a12d38f2f6bb1d01ea165f07ed6a94ef851a2b",
    ),
    "A4d_backticks_with_text_not_closer": (
        "```\n```not closer\n# comment\n```",
        "85d91de1559fde57ce2a84b66e137066118d09ad571966e7b20fcc168b1f6630",
    ),
    "A4e_backtick_in_backtick_info_not_opener": (
        "```bash`x\n# comment\nmore",
        "092a19784a2e9c4bb2861ea2c71278b09cc6c7cc4f9c7197573e1847c39d96f7",
    ),
    "H1_tilde_line_does_not_close_backticks": (
        "```\n~~~\n# comment\n```",
        "e33854c02d47821d12348c9f7307c9938bdbe1f194180f5539c494f028b1197b",
    ),
    "H2_shorter_closer_does_not_close": (
        "````\n```\n# comment\n````",
        "a0f465c71708d4f27c830df3df15d47207f542367cecc57bc20e1a0c8b2d498d",
    ),
    "H3_four_space_indent_not_opener": (
        "    ```\n# comment\nmore",
        "b05c1a383ba408469c0e28f4303c8bcafd8d0f81ae677cacffaa1bc5096452ee",
    ),
    "H7_lf_only_line_split": (
        "plain\u2028# x and\x0c# x end\n~~~ info\u2028x\n# comment\n~~~",
        "6edd506531ea10c5acf424b8a1ab5f48c9e70d2bfaf7f039a42c85e97669d814",
    ),
    "B1a_four_space_closer_not_closer": (
        "```\n    ```\n# comment\n```x\n```",
        "13ffb197720c3acea1d6df8a0897cf3b1f5609088bf51977472bb822da17a391",
    ),
    "B1b_two_char_runs_not_openers": (
        "``\n~~\n# comment\n~~\n``",
        "0a8a755b4a94fce3634165ce5be695358122bb55f182126a3e6b1e330a746dc5",
    ),
    "B1c_tab_indent_not_opener": (
        "\t```\n# comment\n```x\n```",
        "9424ef74e13cc3c34f3223fbe8926996bad9aa82f3d7eb6fa47053366612c7d5",
    ),
    "B1d_closer_tail_vt_not_closer": (
        "```\n```\x0b\n# comment\n```x\n```",
        "0c8c28788752666f6f046d693f60c92e38820cb5979c0037e00d2298e0354a1d",
    ),
    "T1_tilde_info_with_tilde": (
        "~~~ a~b\n# comment\n~~~",
        "f1828dc2243b5af703a8065827982a0db75ecaa71c95fd0853fcd31242757909",
    ),
    "T2_shorter_tilde_closer_not_closer": (
        "~~~~\n~~~\n# comment\n~~~~",
        "f9223e69776cd96b69ae270fa7e2ee156334ed1db2f081844a05b225db862db7",
    ),
    "T3_backticks_do_not_close_tildes": (
        "~~~\n```\n# comment\n~~~",
        "d731a69901e82fa1752703c3a7521527fa73b0e58a0a52effa0f6f9da27f4958",
    ),
    "T4_backtick_info_with_tilde": (
        "```a~b\n# comment\n```",
        "90d9cf7b4b4619d200d4469d17803d51ab12e16269014280fe754711890b882d",
    ),
    "T5_one_two_space_indents": (
        " ```\n# comment\n  ```",
        "8c18904d370b2b705eba28d01a79cd11a5ff0c8a6c2eee76574e6d680796ca7a",
    ),
    "T6_much_longer_closer_closes": (
        "```\n# comment\n``````",
        "d3af6bf6f300d90c07d8ed3241849e186c6abb2a0eb24a61c8e5fb05d882eeba",
    ),
    "T7_closer_tail_ff_not_closer": (
        "```\n```\x0c\n# comment\n```x\n```",
        "5f76ae3e845afd0cd8631616786c84b8cac52817bfe3af02f59db3d30ab6462e",
    ),
    "T8_nbsp_indent_not_opener": (
        "\xa0```\n# comment\n```x\n```",
        "3da6fddc2e6d48681e8ca1d2077d5c3552a6369aff866fad33e3bbc5eaaf9ded",
    ),
    "T9_backtick_info_with_space_and_controls": (
        "```a b\tc\x0bd\x0ce\x1cf\x85g\xa0h\u2028i|j\n# comment\n```",
        "ca26c89bda81dcd236f49c0443db0fc92f27188762f6a2b0f11ef9175fbf3746",
    ),
    "T10_tilde_info_with_space_and_controls": (
        "~~~a b\tc\x0bd\x0ce\x1cf\x85g\xa0h\u2028i|j\n# comment\n~~~",
        "65536275398d6064e5f7c9f1df4c3fa40c177952adaed88a54cc367bafeaa8a7",
    ),
    "T11_closer_tail_fs_not_closer": (
        "```\n```\x1c\n# comment\n```x\n```",
        "078aaba08f5963c237ba7c79556ea3091b2ece2f240223c0fb8f148d90cda576",
    ),
    "T12_closer_tail_nel_not_closer": (
        "```\n```\x85\n# comment\n```x\n```",
        "2f0dba5df1195c2693c0c0aa7f39d68d4ce8d46b2a074e650f2e66e5c72c7ed7",
    ),
    "T13_closer_tail_nbsp_not_closer": (
        "```\n```\xa0\n# comment\n```x\n```",
        "8e73cb9fdbb27f5ab15ba3e90861d24196c6b88f9b76d013ff250c3fd6ee3372",
    ),
    "T14_closer_tail_ls_not_closer": (
        "```\n```\u2028\n# comment\n```x\n```",
        "3fa42647f6b8a053dbd2db5e63d8fd3c7607b6c2226318f7d2276e114bbbb0ee",
    ),
    "T15_other_indents_not_opener": (
        "\x0b```x\n\x0c```x\n\x1c```x\n\x85```x\n\u2028```x\n# comment\n```x\n```",
        "6a42299801e937462a3d2fa22e2fc488a61ade19ebd660fb5a2d954d1c243578",
    ),
    "T16_other_indents_not_closer": (
        "```\n\t```\n\x0b```\n\x0c```\n\x1c```\n\x85```\n\xa0```\n\u2028```\n# comment\n```x\n```",
        "017145e0c7ded00f15692caf235d2986e779e1ba62b85a8c2dd0314c48312117",
    ),
}


def _node() -> str:
    node = shutil.which("node")
    if not node:
        raise AssertionError("node is required to run scripts/check-section-hashes.mjs")
    return node


class CheckSectionHashesTest(unittest.TestCase):
    def _run_both(self, source: str, digest: str) -> dict[str, tuple[int, str, str, str]]:
        """Write one synthetic spec root and run both checkers on it."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            spec = root / "spec"
            spec.mkdir()
            meta = {
                "source_file": SRC,
                "hash_algorithm": "sha3-256",
                "section_headings": {KEY: HEADING},
                "sections": {KEY: digest},
            }
            (spec / "SECTION_HASHES.json").write_text(json.dumps(meta), encoding="utf-8")
            (root / SRC).write_bytes(source.encode("utf-8"))
            env = {k: v for k, v in os.environ.items() if k != "RUBIN_SPEC_ROOT"}
            runs = {
                "py": [sys.executable, str(PY_CHECKER)],
                "mjs": [_node(), str(MJS_CHECKER), "--spec-root", str(spec)],
            }
            out = {}
            for name, cmd in runs.items():
                p = subprocess.run(  # nosec B603
                    cmd, cwd=root, env=env, capture_output=True, text=True, check=False
                )
                out[name] = (p.returncode, p.stdout, p.stderr, str(spec))
            return out

    def _assert_outcome(self, source: str, digest: str, outcome: str) -> None:
        """Assert the same exit code and outcome for both checkers (H4)."""
        res = self._run_both(source, digest)
        rc, out, err, _ = res["py"]
        if outcome == "ok":
            self.assertEqual((rc, out, err), (0, "OK: SECTION_HASHES.json matches pinned sections.\n", ""))
        elif outcome == "mismatch":
            self.assertEqual(rc, 1, err)
            self.assertIn(f"FAIL: section {KEY} hash mismatch\n", err)
        else:
            self.assertEqual(rc, 1, err)
            self.assertIn(f"ERROR: section {KEY}: source {SRC} ends inside an unclosed fence\n", err)
            self.assertNotIn("cannot extract", err)
            self.assertNotIn("OK", out)
        rc, out, err, spec = res["mjs"]
        if outcome == "ok":
            self.assertEqual(rc, 0, err)
            self.assertEqual(out, f"OK   [{KEY}]\nOK: all 1 section hashes match ({spec})\n")
        elif outcome == "mismatch":
            self.assertEqual(rc, 1, err)
            self.assertIn(f"FAIL [{KEY}] hash mismatch\n", err)
        else:
            self.assertEqual(rc, 1, err)
            self.assertIn(f"FAIL [{KEY}] source {SRC} ends inside an unclosed fence\n", err)
            self.assertNotIn("missing section", err)
            self.assertNotIn(f"OK   [{KEY}]", out)
            self.assertEqual(err.splitlines()[-1], "FAILED: 1/1 section hashes mismatch")

    def test_a3_fenced_heading_line_does_not_end_section(self) -> None:
        self._assert_outcome("# Doc\n\n" + A3_SECTION + NEXT, A3_DIGEST, "ok")

    def test_r1_change_after_fence_is_mismatch(self) -> None:
        src = "# Doc\n\n" + A3_SECTION.replace("RULE B", "RULE C") + NEXT
        self._assert_outcome(src, A3_DIGEST, "mismatch")

    def test_r2_unclosed_fence_after_section(self) -> None:
        self._assert_outcome("# Doc\n\n" + A3_SECTION + NEXT + "```\nopen", A3_DIGEST, "unclosed")

    def test_r2_unclosed_fence_before_heading(self) -> None:
        self._assert_outcome("# Doc\n\n~~~~\nopen\n\n" + A3_SECTION + NEXT, A3_DIGEST, "unclosed")

    def test_h5_fenced_copy_of_heading_is_not_section_start(self) -> None:
        src = "# Doc\n\n```\n" + HEADING + "\nFAKE\n```\n\n" + A3_SECTION + NEXT
        self._assert_outcome(src, A3_DIGEST, "ok")

    def test_h6_lone_cr_line_endings(self) -> None:
        src = ("# Doc\n\n" + A3_SECTION + NEXT).replace("\n", "\r")
        self._assert_outcome(src, A3_DIGEST, "ok")

    def test_a1_error_path_multi_member(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            spec = root / "spec"
            spec.mkdir()
            meta = {
                "source_file": SRC,
                "hash_algorithm": "sha3-256",
                "allowed_source_files": [SRC, "spec/OTHER.md", "spec/UNUSED.md"],
                "section_headings": {"bad": HEADING, "nohash": HEADING, "good": HEADING},
                "section_sources": {"bad": "spec/OTHER.md", "nohash": "spec/OTHER.md"},
                "sections": {"bad": A3_DIGEST, "good": A3_DIGEST},
            }
            (spec / "SECTION_HASHES.json").write_text(json.dumps(meta), encoding="utf-8")
            (root / SRC).write_text("# Doc\n\n" + A3_SECTION + NEXT, encoding="utf-8")
            (spec / "OTHER.md").write_text(HEADING + "\n\n```\nopen\n", encoding="utf-8")
            (spec / "UNUSED.md").write_text("# U\n\n```\nopen\n", encoding="utf-8")
            env = {k: v for k, v in os.environ.items() if k != "RUBIN_SPEC_ROOT"}
            kw = {"cwd": root, "env": env, "capture_output": True, "text": True, "check": False}
            py = subprocess.run([sys.executable, str(PY_CHECKER)], **kw)  # nosec B603
            mjs = subprocess.run(  # nosec B603
                [_node(), str(MJS_CHECKER), "--spec-root", str(spec)], **kw
            )
        unclosed = "source spec/OTHER.md ends inside an unclosed fence\n"
        self.assertEqual(
            (py.returncode, py.stdout, py.stderr),
            (1, "", f"ERROR: section bad: {unclosed}"
             "ERROR: missing expected hash for section key: nohash\n"),
        )
        self.assertEqual(
            (mjs.returncode, mjs.stdout, mjs.stderr),
            (1, "OK   [good]\n", f"FAIL [bad] {unclosed}FAIL [nohash] {unclosed}"
             "FAILED: 2/3 section hashes mismatch\n"),
        )

    def test_fence_rule_corpus(self) -> None:
        for name, (body, digest) in CORPUS.items():
            with self.subTest(name):
                self._assert_outcome("# Doc\n\n" + INTRO + body + TAIL, digest, "ok")

    def test_unchanged_line_handling(self) -> None:
        # CRLF, heading trailing whitespace, other Unicode separators, final bare `##` without LF.
        src = "# Doc\r\n\r\n## 1. Sec \t\r\n\r\nintro\x0b# x\x1c# x\x1d# x\x1e# x\x85# x\u2029# x\r\n##"
        self._assert_outcome(src, LINES_DIGEST, "ok")

    def test_unchanged_section_structure(self) -> None:
        self._assert_outcome(
            "# Doc\n\n## 1. Sec\n\n # not end\n   ## not end\n### Sub\n\nbody\n## 2. Next\n\n## 1. Sec\n\ndup\n",
            "f9e8db5abad2096c4ad90e335de534e86aac2358d4db5149cbb1194c1029f6b1",
            "ok",
        )

    def test_unchanged_exact_heading_line(self) -> None:
        # Earlier lines that extend the heading, replace its ".", end with it or differ in case are not the start.
        self._assert_outcome(
            "# Doc\n\n## 1. Section\n\nother\n## 1x Sec\n### 1. Sec\n## 1. sec\n## 1. Sec\n\nbody\n## 2. Next\n",
            "3a7c08d56be0c5824ad9cd560ad2006565d47070ce29eb3619de6bbb1b50937d",
            "ok",
        )

    def test_unchanged_section_edges(self) -> None:
        # Heading on source line 1; the next heading follows directly and is the last line, without LF.
        self._assert_outcome(
            "## 1. Sec\n## 2. Next",
            "9e28dd281b3d15a99155a2512be33a72b25b9e9b1bcc79f6ba19a742adf01e57",
            "ok",
        )

    def test_unchanged_missing_heading(self) -> None:
        res = self._run_both("# Doc\n\nbody\n", A3_DIGEST)
        self.assertEqual(
            res["py"][:3],
            (1, "", "ERROR: cannot extract sec from spec/RUBIN_L1_CANONICAL.md: heading not found: '## 1. Sec'\n"),
        )
        self.assertEqual(
            res["mjs"][:3],
            (1, "", "FAIL [sec] missing section: ## 1. Sec (spec/RUBIN_L1_CANONICAL.md)\n"
             "FAILED: 1/1 section hashes mismatch\n"),
        )

    def test_excluded_bare_heading_before_final_lf(self) -> None:
        # Contract-excluded, Python only: a bare `##` line before the final LF still ends the section.
        res = self._run_both("# Doc\n\n## 1. Sec\n\nintro\n##\n", PIN_PY_DIGEST)
        self.assertEqual(res["py"][:3], (0, "OK: SECTION_HASHES.json matches pinned sections.\n", ""))

    def test_unchanged_heading_whitespace_classes(self) -> None:
        self._assert_outcome(
            "# Doc\n\n## 1. Sec\x0c\xa0\n\nbody\n##\x0cNext\nafter\n",
            "bd3b63c53a81dcc984f7fce4155fba51b11d2d70fcae7e817f8ebf6226d1f667",
            "ok",
        )

    def test_excluded_heading_differences_are_kept(self) -> None:
        # Contract-excluded, per checker: Python ends at a bare `##` and needs column 0; .mjs trims.
        # Not an H4 parity input: the two checkers are expected to differ here.
        src = "# Doc\n\n ## 1. Sec\n\nfake\n##\nmore\n\n## 1. Sec\n\nintro\n##\nafter\n"
        for name, digest in (("py", PIN_PY_DIGEST), ("mjs", PIN_MJS_DIGEST)):
            self.assertEqual(self._run_both(src, digest)[name][0], 0, name)


if __name__ == "__main__":
    unittest.main()
