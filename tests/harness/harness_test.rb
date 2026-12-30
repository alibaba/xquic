# frozen_string_literal: true

require "fileutils"
require "json"
require "open3"
require "rbconfig"
require "tmpdir"
require "yaml"

class HarnessTest
  ROOT = File.expand_path("../..", __dir__)
  ASCII = {"LC_ALL" => "C", "LANG" => "C", "RUBYOPT" => "-EUS-ASCII"}.freeze

  def run
    scenarios = public_methods(false).grep(/\Atest_/).sort
    abort "No Harness regression scenarios found" if scenarios.empty?

    failures = 0
    scenarios.each do |scenario|
      public_send(scenario)
    rescue StandardError => error
      failures += 1
      warn "#{scenario}: #{error.class}: #{error.message}"
      warn error.backtrace.first(5).join("\n")
    end
    puts "#{scenarios.length} scenarios, #{failures} failures"
    failures.zero?
  end

  def test_path_discovery_composes_tasks_and_prefers_required_context
    with_fixture do |root|
      docs = select_context(root, "--task", "docs", "--path", "src/feature.c")
      assert_equal ["docs/style.md"], docs.fetch("read")
      assert_equal ["docs/contract.md"], docs.fetch("references")
      assert_empty docs.fetch("validation")

      combined = select_context(root, "--task", "docs", "--task", "test",
                                "--path", "src/feature.c", "--path", "new.c")
      assert_equal ["docs/style.md", "docs/contract.md", "harness/skills/check/SKILL.md"],
                   combined.fetch("read")
      assert_empty combined.fetch("references")
      assert_equal ["transport.feature"], combined.fetch("validation").map { |v| v.fetch("scope") }
      assert_equal ["new.c"], combined.fetch("unmatched_paths")
      assert_equal({"changed" => ["docs/contract.md"]},
                   combined.fetch("update_when").fetch("transport.feature"))
    end
  end

  def test_discovery_exposes_metadata_without_skill_body
    with_fixture do |root|
      tasks = select_context(root, "--list").fetch("tasks")
      assert_equal ["docs", "test"], tasks.map { |task| task.fetch("name") }
      skill = select_context(root, "--skills").fetch("skills").first
      assert_equal ["test"], skill.fetch("tasks")
      assert_equal "Use when verifying café.", skill.fetch("description")
      refute_includes skill.values, "Skill body."
    end
  end

  def test_root_entry_links_to_development_constraints
    guide = File.read(File.join(ROOT, "AGENTS.md"), encoding: "UTF-8")
    headings = guide.lines.map(&:strip)
    ["Mandatory Preflight", "Project Structure", "Sources of Truth", "Change Rules", "Done Evidence"].each do |section|
      assert_includes headings, "## #{section}"
    end
    assert headings.index("## Project Structure") < headings.index("## Sources of Truth")
    refute_includes guide, "CONTRIBUTING.md"
    %w[README.md README.md#commit-messages coding.md#c-style coding.md#what-to-write
       validation.md#static-checks validation.md#harness-checks case-ids.md#client-to-server-case-id-namespace
       delivery.md#publication-workflow].each do |target|
      assert_includes guide, "](harness/development/#{target})"
    end
    assert_includes guide, "](harness/skills/issue-check/SKILL.md)"
    assert_includes guide, "](harness/skills/xquic-pr-pre-review/SKILL.md)"
  end

  def test_project_tasks_disclose_their_development_constraints
    development = "harness/development/README.md"
    coding = "harness/development/coding.md"
    validation = "harness/development/validation.md"
    delivery = "harness/development/delivery.md"
    {
      "code" => [development, coding, validation],
      "docs" => [coding],
      "build" => [validation],
      "test" => [validation],
      "issue-check" => ["harness/skills/issue-check/SKILL.md"],
      "git" => ["harness/skills/xquic-safe-push/SKILL.md"],
      "pr" => [delivery, validation, "harness/skills/xquic-pr-formatting/SKILL.md"],
    }.each do |task, required|
      read = select_context(ROOT, "--task", task).fetch("read")
      assert_empty required - read, "#{task} is missing required development context"
      refute_includes read, "CONTRIBUTING.md"
    end
    review = select_context(ROOT, "--task", "pr-review")
    assert_equal ["harness/skills/xquic-pr-pre-review/SKILL.md"], review.fetch("read")
    static = select_context(ROOT, "--task", "validate", "--task", "validate", "--path", "scripts/validate.sh")
    assert_empty static.fetch("skills")
    assert_equal ["validate", "build"], static.fetch("validation").map { |hint| hint.fetch("scope") }
    assert_equal 'bash scripts/validate.sh static "$base_sha"', static.fetch("validation").first.fetch("command")
    help, status = Open3.capture2e("bash", "scripts/validate.sh", "--help", chdir: ROOT)
    assert status.success?, help
    assert_includes help, "ruby harness/scripts/context.rb --task pr-review"
  end

  def test_c_style_reports_formatting_only_on_changed_lines
    with_c_style_checkout("int legacy=1;\nint before = 1;\n") do |root|
      source = "int legacy=1;\nint after=2;\n"
      File.write(File.join(root, "sample.c"), source)
      legacy = "<replacement offset='10' length='0'> </replacement>"
      result, status = run_c_style(root, legacy)
      assert status.success?, result

      changed = "<replacement offset='#{source.index('=2')}' length='0'> </replacement>"
      result, status = run_c_style(root, legacy + changed)
      refute status.success?, result
      assert_match(/sample\.c:2:\d+:.*clang-format/, result)
      refute_match(/sample\.c:1:/, result)
      assert_equal source, File.read(File.join(root, "sample.c"))

      result, status = run_c_style(root, version: "17.0.6")
      refute status.success?, result
      assert_match(/clang-format 18 is required.*17\.0\.6/, result)
    end
  end

  def test_c_style_checks_line_width_and_lexes_line_comments
    with_c_style_checkout("/* legacy // text */\n") do |root|
      source = <<~'C'
        /* legacy // text */
        const char *url = "https://example.com";
        const char *quoted = "\"// not a comment";
        #include <keep//header.h>
        int count; // actual comment
        /\
        / continued comment marker
      C
      source += "/* #{'x' * 81} */\n"
      File.write(File.join(root, "sample.c"), source)
      result, status = run_c_style(root)
      refute status.success?, result
      assert_match(/sample\.c:5:\d+:.*line comment/, result)
      assert_match(/sample\.c:6:\d+:.*line comment/, result)
      assert_match(/sample\.c:8:\d+:.*80 columns/, result)
      refute_match(/sample\.c:[1-4]:/, result)
    end
  end

  def test_c_style_rejects_new_vendor_path_without_a_formatter
    with_c_style_checkout("int value;\n") do |root|
      path = File.join(root, "third_party", "new.txt")
      FileUtils.mkdir_p(File.dirname(path))
      File.write(path, "vendor content\n")
      assert system("git", "-C", root, "add", "--", "third_party/new.txt")
      result, status = run_c_style(root, "", formatter: "/missing/clang-format")
      refute status.success?, result
      assert_includes result, "third_party/new.txt"
    end
  end

  def test_c_style_checks_changed_multiline_block_comment_layout
    with_c_style_checkout("/*\nlegacy text\n*/\n") do |root|
      path = File.join(root, "sample.c")
      File.write(path, <<~C)
        /*
        legacy text
        */

        /**
         * Good documentation.
         */
      C
      output, status = run_c_style(root)
      assert status.success?, output

      File.write(path, File.read(path).sub(" * Good documentation.", " Bad documentation."))
      output, status = run_c_style(root)
      refute status.success?, output
      assert_match(/sample\.c:6:\d+:.*block comment/, output)
    end
  end

  def test_c_style_keeps_legacy_lines_out_of_a_pure_rename
    with_c_style_checkout("int legacy=1;\n") do |root|
      assert system("git", "-C", root, "mv", "sample.c", "renamed file.c")
      result, status = run_c_style(root, "", formatter: "/missing/clang-format")
      assert status.success?, result
    end
  end

  def test_c_style_regression_uses_clang_format_for_members_and_if
    with_c_style_checkout("int legacy=1;\n") do |root|
      path = File.join(root, "sample.c")
      good = <<~C
        int legacy=1;

        typedef struct {
            int           count;
            unsigned long limit;
        } xqc_config_t;

        int
        xqc_sample(int value)
        {
            if (value) {
                return 1;
            } else {
                return 0;
            }
        }
      C
      formatter = ENV.fetch("CLANG_FORMAT", "clang-format")
      File.write(path, good)
      output, status = run_c_style(root, formatter: formatter)
      assert status.success?, output

      bad = good.sub("int           count;", "int count;").sub("if (value) {", "if(value){")
      File.write(path, bad)
      output, status = run_c_style(root, formatter: formatter)
      refute status.success?, output
      assert_match(/sample\.c:4:\d+:.*clang-format/, output)
      assert_match(/sample\.c:11:\d+:.*clang-format/, output)
      refute_match(/sample\.c:1:/, output)
      assert_equal bad, File.read(path)

      File.write(path, good.sub("if (value) {\n        return 1;\n    } else {", "if (value)\n        return 1;\n    else {"))
      output, status = run_c_style(root, formatter: formatter)
      refute status.success?, output
      assert_match(/sample\.c:11:\d+:.*clang-format/, output)
    end
  end

  def test_c_style_checks_member_groups_and_one_member_per_line
    old = <<~C
      typedef struct {
          int  count;
          long limit;
      } xqc_config_t;
    C
    with_c_style_checkout(old) do |root|
      path = File.join(root, "sample.c")
      formatter = ENV.fetch("CLANG_FORMAT", "clang-format")
      File.write(path, old.sub("    long limit;\n", "    long limit;\n    unsigned long threshold;\n"))
      output, status = run_c_style(root, formatter: formatter)
      refute status.success?, output
      assert_match(/sample\.c:[23]:\d+:.*clang-format/, output)

      File.write(path, old.sub("int  count;", "int  count, index;"))
      output, status = run_c_style(root, formatter: formatter)
      refute status.success?, output
      assert_match(/sample\.c:2:\d+:.*one member per line/, output)

      File.write(path, old.sub("int  count;", "int  count; /* one */"))
      output, status = run_c_style(root, formatter: formatter)
      assert status.success?, output

      File.write(path, old.sub("int  count;", "int                   count;")
                          .sub("long limit;", "long                  limit;"))
      output, status = run_c_style(root, formatter: formatter)
      assert status.success?, output
    end
  end

  def test_c_style_checks_new_cunit_callback_names_and_signatures
    registry = "tests/unittest/main.c"
    legacy = "    CU_add_test(pSuite, \"legacy\", legacy_callback);\n"
    with_c_style_checkout("int value;\n", files: {registry => legacy}) do |root|
      File.write(File.join(root, "tests/unittest/cases.c"), <<~C)
        void xqc_test_settings_happy(void) {}
        void xqc_test_settings_bad() {}
        void sample_callback(void) {}
      C
      assert system("git", "-C", root, "add", "-N", "--", "tests/unittest/cases.c")
      good = legacy + "    CU_add_test(pSuite, \"settings_\" \"happy\", xqc_test_settings_happy);\n"
      File.write(File.join(root, registry), good)
      output, status = run_c_style(root)
      assert status.success?, output

      File.write(File.join(root, registry), good + <<~C)
        CU_add_test(pSuite, "bad name", sample_callback);
        CU_add_test(pSuite, "bad signature", xqc_test_settings_bad);
      C
      output, status = run_c_style(root)
      refute status.success?, output
      assert_match(/sample_callback.*xqc_test_<module>_<scenario>/, output)
      assert_match(/xqc_test_settings_bad.*\(void\)/, output)
      refute_match(/legacy_callback/, output)

      File.write(File.join(root, registry), good + <<~C)
        CU_add_test(pSuite, "indirect",
                    WRAPPED_CALLBACK(xqc_test_settings_happy));
      C
      output, status = run_c_style(root)
      refute status.success?, output
      assert_match(/cannot check CUnit naming/, output)
    end
  end

  def test_log_format_takes_the_grammar_from_the_formatter
    formatter = <<~C
      unsigned char *
      xqc_vsprintf(unsigned char *buf, unsigned char *last, const char *fmt, va_list args)
      {
          while (*fmt) {
              if (*fmt == '%') {
                  fmt++;
                  for ( ;; ) {
                      switch (*fmt) {
                      case 'u':
                          fmt++;
                          continue;
                      case '.':
                          fmt++;
                          break;
                      default:
                          break;
                      }
                      break;
                  }
                  switch (*fmt) {
                  case 'd':
                      break;
                  case 'Q':
                      break;
                  default:
                      *buf++ = *fmt++;
                      continue;
                  }
              }
              fmt++;
          }
          return buf;
      }
    C
    sample = "void\nsample(unsigned char *b, unsigned char *e, va_list args)\n{\n" \
             "    xqc_vsprintf(b, e, \"|%Q|%ud|%.12d|\", args);\n" \
             "    xqc_vsprintf(b, e, \"|%ui|\", args);\n}\n"
    with_log_format_checkout("src/common/xqc_str.c" => formatter, "src/sample.c" => sample) do |root|
      output, status = run_log_format(root)
      refute status.success?, output
      assert_equal "src/sample.c:5: xqc_vsprintf(): \"%ui\" is no xqc_vsprintf() conversion: " \
                   "it prints \"i\" and reads no argument\nLog formats: 1 problem\n", output
    end
  end

  def test_log_format_reports_the_formats_xqc_vsprintf_misreads
    sources = %w[src/common/xqc_str.c src/common/xqc_str.h src/common/xqc_log.h src/common/xqc_log.c]
    files = sources.to_h { |path| [path, File.read(File.join(ROOT, path), encoding: "UTF-8")] }
    good = <<~'C'
      /* a log that %lld in a comment does not trouble: "%zu" */
      #define SAMPLE_GOOD_LEN 8
      #define SAMPLE_LOG(log, fmt, ...) xqc_log(log, XQC_LOG_INFO, "|sample|" fmt, __VA_ARGS__)
      #define SAMPLE_TWICE(log, fmt, ...)                                        \
          do {                                                                   \
              xqc_log(log, XQC_LOG_INFO, fmt, __VA_ARGS__);                      \
              xqc_log(log, XQC_LOG_INFO, "|twice|%ud|", 2u);                     \
          } while (0)

      static void
      sample_log(xqc_log_t *log, const char *fmt, ...)
      {
          unsigned char buf[64];
          va_list args;
          va_start(args, fmt);
          xqc_vsprintf(buf, buf + sizeof(buf), fmt, args);
          va_end(args);
      }

      void
      sample(xqc_log_t *log, xqc_connection_t *conn, size_t n, int64_t v, unsigned char *b)
      {
          xqc_log(log, XQC_LOG_DEBUG, "|%uz|%L|%uL|%ui|%xi|%08Xi|%*s|%.2f|%V|%%|%p|%c%N",
                  n, v, (uint64_t) v, (uint64_t) v, (uint64_t) v, (uint64_t) v, n, "s", 1.0,
                  &str, b, 'c');
          xqc_conn_log(conn, XQC_LOG_DEBUG, "|conn|%ud|", 1u);
          SAMPLE_LOG(log, "|wrapped|%d|", 1);
          sample_log(log, "|function|%ui|", (uint64_t) 1);
          xqc_sprintf(b, b + 8, "|"
                      "split|%"
                      "ud|", 1u);
          xqc_log(log, XQC_LOG_DEBUG, "|%%|%N|%ud|%*s|%*s|%*s|", 1u, (size_t) SAMPLE_GOOD_LEN, "s",
                  sizeof("s") - SAMPLE_GOOD_LEN / 8, "s", n, "s");
          xqc_conn_log(conn, XQC_LOG_DEBUG, "|conn|%*s|", (size_t) 8, "s");
      }
    C
    bad = <<~'C'
      #define SAMPLE_BAD_LEN (8u)
      #define SAMPLE_BAD_SUM (SAMPLE_BAD_LEN + 1)
      #define SAMPLE_BAD_TWICE(log, fmt, ...)                                    \
          do {                                                                   \
              xqc_log(log, XQC_LOG_INFO, fmt, __VA_ARGS__);                      \
              xqc_log(log, XQC_LOG_INFO, "|twice|%llu|", 2ull);                  \
          } while (0)

      void
      sample_bad(xqc_log_t *log, xqc_connection_t *conn, size_t n, unsigned char *b)
      {
          xqc_log(log, XQC_LOG_DEBUG, "|bar|%u|", 1u);
          xqc_log(log, XQC_LOG_DEBUG, "|short|%hu|", 1);
          xqc_log(log, XQC_LOG_DEBUG, "|hex|%x:|", 1u);
          xqc_log(log, XQC_LOG_DEBUG, "|prec|%.*s|", 1, "s");
          xqc_log(log, XQC_LOG_DEBUG, "|left|%-5s|", "s");
          xqc_log(log, XQC_LOG_DEBUG, "|ll|%lld|%llx|", 1LL, 1LL);
          xqc_log_error(log, "|z|%zu|", n);
          xqc_log(log, XQC_LOG_DEBUG, "|ld|%Lf|", 1.0L);
          xqc_log(log, XQC_LOG_DEBUG, "|pri|%"
                  PRIu64 "|", (uint64_t) n);
          xqc_sprintf(b, b + 8, "|end|%");
          xqc_conn_log(conn, XQC_LOG_DEBUG, "|conn|%lu|", 1ul);
          SAMPLE_LOG(log, "|wrapped|%zd|", (ssize_t) n);
          sample_log(log, "|function|%j|", 1);
          xqc_log(log, XQC_LOG_DEBUG, "|%%|%N|%ud|%*s|", 1u, 8, "s");
          xqc_sprintf(b, b + 8, "|macro|%*s|%*s|", SAMPLE_BAD_LEN, "s", SAMPLE_BAD_SUM * 2, "s");
          xqc_conn_log(conn, XQC_LOG_DEBUG, "|cast|%*s|",
                       (int) n, "s");
          SAMPLE_LOG(log, "|wrapped|%*s|", (unsigned long) n, "s");
          sample_log(log, "|function|%*s|", (uint32_t)n, "s");
      }
    C
    with_log_format_checkout(files.merge("src/sample.c" => good)) do |root|
      [{}, ASCII].each do |env|
        output, status = run_log_format(root, env)
        assert status.success?, output
        assert_equal "Log formats: PASS\n", output
      end

      File.write(File.join(root, "src/sample_bad.c"), bad)
      assert system("git", "-C", root, "add", "--", "src/sample_bad.c")
      length = '"%*s" reads the "*" argument as a size_t, and '
      expected = [
        [6, 'xqc_log(): "%llu" is printf syntax: xqc_vsprintf() reads "%l" and prints "lu"'],
        [12, 'xqc_log(): "%u|" is no xqc_vsprintf() conversion: it prints "|" and reads no argument'],
        [13, 'xqc_log(): "%h" is no xqc_vsprintf() conversion: it prints "h" and reads no argument'],
        [14, 'xqc_log(): "%x:" is no xqc_vsprintf() conversion: it prints ":" and reads no argument'],
        [15, 'xqc_log(): "%.*" is no xqc_vsprintf() conversion: it prints "*" and reads no argument'],
        [16, 'xqc_log(): "%-" is no xqc_vsprintf() conversion: it prints "-" and reads no argument'],
        [17, 'xqc_log(): "%lld" is printf syntax: xqc_vsprintf() reads "%l" and prints "ld"'],
        [17, 'xqc_log(): "%llx" is printf syntax: xqc_vsprintf() reads "%l" and prints "lx"'],
        [18, 'xqc_log_error(): "%zu" is printf syntax: xqc_vsprintf() reads "%z" and prints "u"'],
        [19, 'xqc_log(): "%Lf" is printf syntax: xqc_vsprintf() reads "%L" and prints "f"'],
        [21, "xqc_log(): PRIu64 in the format is not a string literal; " \
             "write the xqc_vsprintf() conversion instead"],
        [22, 'xqc_sprintf(): the format ends inside the conversion "%"'],
        [23, 'xqc_conn_log(): "%lu" is printf syntax: xqc_vsprintf() reads "%l" and prints "u"'],
        [24, 'SAMPLE_LOG(): "%zd" is printf syntax: xqc_vsprintf() reads "%z" and prints "d"'],
        [25, 'sample_log(): "%j" is no xqc_vsprintf() conversion: it prints "j" and reads no argument'],
        [26, "xqc_log(): #{length}8 is an integer constant: cast it to size_t"],
        [27, "xqc_sprintf(): #{length}SAMPLE_BAD_LEN is the integer constant (8u): cast it to size_t"],
        [27, "xqc_sprintf(): #{length}SAMPLE_BAD_SUM * 2 is an integer constant: cast it to size_t"],
        [29, "xqc_conn_log(): #{length}(int) n has the type int: cast it to size_t"],
        [30, "SAMPLE_LOG(): #{length}(unsigned long) n has the type unsigned long: cast it to size_t"],
        [31, "sample_log(): #{length}(uint32_t)n has the type uint32_t: cast it to size_t"],
      ].map { |line, message| "src/sample_bad.c:#{line}: #{message}" }
      [{}, ASCII].each do |env|
        output, status = run_log_format(root, env)
        refute status.success?, output
        assert_equal expected + ["Log formats: #{expected.length} problems"], output.lines.map(&:chomp)
      end
    end
  end

  def test_utf8_input_path_matches_or_reports_under_ascii_locale
    with_fixture do |root|
      result = select_context(root, "--task", "docs", "--path", "docs/中文.md")
      assert_equal ["docs/中文.md"], result.fetch("unmatched_paths")
    end
  end

  def test_utf8_checkout_path_works_under_ascii_locale
    with_fixture("仓库") do |root|
      result = select_context(root, "--task", "test", "--path", "src/feature.c",
                              "--path", "docs/中文.md")
      assert_includes result.fetch("read"), "docs/contract.md"
      assert_equal ["docs/中文.md"], result.fetch("unmatched_paths")
    end
  end

  def test_unknown_task_outside_path_and_missing_reference_fail
    with_fixture do |root|
      assert_cli_error(root, /unknown task: absent/, "--task", "absent")
      assert_cli_error(root, /outside repository/, "--task", "docs", "--path", "../escape")
      File.delete(File.join(root, "docs/contract.md"))
      assert_cli_error(root, /missing context.*docs\/contract\.md/,
                       "--task", "test", "--path", "src/feature.c")
    end
  end

  def test_invalid_task_skill_and_route_field_are_rejected
    with_fixture do |root|
      path = File.join(root, "harness/routing.yml")
      manifest = YAML.load_file(path)
      manifest["tasks"]["test"]["skills"] << "missing"
      manifest["tasks"]["test"]["validation"] = {"command" => []}
      manifest["modules"]["transport"]["require"] = ["docs/contract.md"]
      manifest["test_routing"] = {}
      File.write(path, YAML.dump(manifest))
      output, status = Open3.capture2e(ASCII, RbConfig.ruby,
                                      File.join(ROOT, "harness/scripts/harness_manifest_check.rb"), root)
      refute status.success?, output
      assert_match(/unknown skill missing/, output)
      assert_match(/tasks\.test\.validation\.command must be a non-empty string/, output)
      assert_match(/unknown field.*require/, output)
      assert_match(/test_routing\.case_manifest: repository path must be a string/, output)
    end
  end

  def test_static_gate_reads_utf8_under_ascii_locale
    output, status = Open3.capture2e(ASCII, "bash", "harness/scripts/xqc_harness_check.sh", chdir: ROOT)
    assert status.success?, output
  end

  def test_static_command_propagates_each_check_result
    Dir.mktmpdir do |root|
      scripts = File.join(root, "harness/scripts")
      FileUtils.mkdir_p(scripts)
      FileUtils.mkdir_p(File.join(root, "scripts"))
      entry = File.join(root, "scripts/validate.sh")
      FileUtils.cp(File.join(ROOT, "scripts/validate.sh"), entry)
      File.write(File.join(scripts, "xqc_harness_check.sh"), "echo layout\nexit \"$LAYOUT_RC\"\n")
      File.write(File.join(scripts, "check_c_style.rb"), 'puts ARGV.fetch(0); exit Integer(ENV.fetch("STYLE_RC"))')
      [[0, 0, "layout\nbase\n", 0], [3, 0, "layout\n", 3], [0, 4, "layout\nbase\n", 4]].each do |layout, style, expected, rc|
        env = {"LAYOUT_RC" => layout.to_s, "STYLE_RC" => style.to_s}
        output, status = Open3.capture2e(env, "bash", entry, "static", "base")
        assert_equal expected, output
        assert_equal rc, status.exitstatus
      end
      _, status = Open3.capture2e("bash", entry, "static")
      assert_equal 2, status.exitstatus
    end
  end

  def test_review_report_checks_published_identity_and_recorded_decisions
    skill = File.join(ROOT, "harness/skills/xquic-pr-pre-review")
    template = File.read(File.join(skill, "SKILL.md"), encoding: "UTF-8")[/^```markdown\n(.*?)^```$/m, 1]
    url = "https://example.org/xquic/pull/7"
    base = "a" * 40
    head = "b" * 40
    report = template.sub("reviewed_base: <commit>", "reviewed_base: #{base}")
                     .sub("reviewed_head: <commit>", "reviewed_head: #{head}").sub("<PR URL>", url)
                     .sub("format_result: <pass|fail|inconclusive>", "format_result: pass")
                     .sub("pre_review_result: <true|false>", "pre_review_result: true")
                     .gsub(/^Status: .*$/, "Status: pass")
                     .sub(/^Format evidence: .*$/, "Format evidence: static.log, exit 0; checked sample.c:10")
    Dir.mktmpdir do |dir|
      path = File.join(dir, "report.md")
      check = lambda do |body|
        File.write(path, body)
        Open3.capture2e(ASCII, RbConfig.ruby, File.join(skill, "check_report.rb"), path, url, base, head)
      end
      output, status = check.call(report)
      assert status.success?, output
      quoted = report.sub(/^Format evidence: .*$/, "Format evidence:\n```text\nStatus: fail\nsee static.log and sample.c:10\n```")
      output, status = check.call(quoted)
      assert status.success?, output
      output, status = check.call(report.sub("format_result: pass", "format_result: inconclusive\nformat_result: pass"))
      refute status.success?, output
      assert_includes output, "Ambiguous review metadata"
      {
        base => head, head => base, url => "another PR", "format_result: pass" => "format_result: fail",
        "pre_review_result: true" => "pre_review_result: false", "Status: pass" => "Status: inconclusive",
        "## 2. Validation Coverage" => "## 3. Other", "Format evidence:" => "Missing field:",
        "Status: pass\nSources:" => "Status: not-applicable\nSources:",
      }.each do |before, after|
        output, status = check.call(report.sub(before, after))
        refute status.success?, "#{before}: #{output}"
      end
    end
  end

  def test_public_route_rejects_a_link_into_private_state
    with_fixture do |root|
      private_dir = File.join(root, ".ai-context")
      FileUtils.mkdir_p(private_dir)
      private_file = File.join(private_dir, "private.md")
      File.write(private_file, "Local only.\n")
      public_file = File.join(root, "docs/contract.md")
      File.delete(public_file)
      File.symlink(private_file, public_file)
      assert_cli_error(root, /private or generated context/, "--task", "test", "--path", "src/feature.c")
    end
  end

  def test_pr_body_path_check_rejects_a_missing_local_reference
    Dir.mktmpdir do |dir|
      body = File.join(dir, "pr.md")
      env = ASCII.merge("XQC_PR_BODY_PATH" => body)
      File.write(body, "Valid change: `AGENTS.md`\n")
      output, status = Open3.capture2e(env, RbConfig.ruby, "harness/scripts/context_check.rb", ROOT, chdir: ROOT)
      assert status.success?, output
      File.write(body, "Stale change: `harness/stale.md`\n")
      output, status = Open3.capture2e(env, RbConfig.ruby, "harness/scripts/context_check.rb", ROOT, chdir: ROOT)
      refute status.success?, output
      assert_match(/PR body references missing path harness\/stale\.md/, output)

      File.write(body, "An unmatched backtick ` and plain text old/path.sh\n")
      output, status = Open3.capture2e(env, RbConfig.ruby, "harness/scripts/context_check.rb", ROOT, chdir: ROOT)
      assert status.success?, output
    end
  end

  def test_markdown_checks_headings_and_marked_bash_examples
    Dir.mktmpdir do |root|
      File.write(File.join(root, "target.md"), <<~MARKDOWN)
        # Café / Setup
        ## Repeat
        ## Repeat
        ## _Café_ and `code_read`
        <a id="manual-anchor"></a>

        ```text
        # Not a heading
        ```
      MARKDOWN
      guide = File.join(root, "guide.md")
      File.write(guide, <<~MARKDOWN)
        ## Local
        [Same file](#local "inline title")
        [`Code label`](#local 'title')
        [Parenthetical](#local (title))
        [Empty destination](<> "current document")
        A multiline `example [literal](missing.md)
        ends here` before [a real link](#local).

        Ordinary `line one
        2. [example](missing.md)` and [visible](#local).

        > Quoted `line one
        [example](missing.md)` and [visible](#local).
        `[code](missing.md)` and ``[example](#absent) with `tick` inside``
        Unmatched ` before a real link [still checked](#local)
        [Heading](target.md#caf%C3%A9--setup)
        [Duplicate heading](target.md#repeat-1)
        [Formatted heading](<target.md#caf%C3%A9-and-code_read>)
        [Explicit anchor][manual]
        [manual]: target.md#manual-anchor

        ```bash
        example <placeholder>
        ```

        ```bash check
        touch "$XQC_BASH_CHECK_SENTINEL"
        ```
      MARKDOWN
      check = <<~'RUBY'
        require "markdown_checks"
        errors = HarnessMarkdown.new(ARGV.fetch(0)).check("guide.md")
        abort errors.join("\n") unless errors.empty?
      RUBY
      args = [RbConfig.ruby, "-I", File.join(ROOT, "harness/scripts"), "-e", check, root]
      sentinel = File.join(root, "executed")
      env = ASCII.merge("XQC_BASH_CHECK_SENTINEL" => sentinel)
      output, status = Open3.capture2e(env, *args)
      assert status.success?, output
      refute File.exist?(sentinel), "The syntax check executed a Bash example"

      File.open(guide, "a") do |file|
        file.write("\n[Hidden heading](target.md#not-a-heading)\n[Missing](#missing)\n\n```bash check\nif true\n```\n")
        file.puts %q{`[sample](missing.md)` [titled](#absent "details")}
        file.puts %q{[`code label`](#absent-single 'details')}
        file.puts %q{[titled](#absent-parens (details))}
        file.puts %q{\` [visible](#escaped-ticks) \`}
        file.puts %q{Unmatched ` before [visible](#unclosed-tick)}
        file.puts <<~MARKDOWN

          # Heading with a lone `
          [visible](#after-heading) ends in a lone `

          - First item ` [visible](#first-item)
          - Second item `

          1. First item ` [visible](#ordered-item)
          2. Second item `

          > A quotation ends with a lone `
          ## [Visible heading](<#quoted-heading>) and another `
        MARKDOWN
      end
      output, status = Open3.capture2e(env, *args)
      refute status.success?, output
      %w[#absent #absent-single #absent-parens #escaped-ticks #unclosed-tick
         #after-heading #first-item #ordered-item <#quoted-heading>].each do |anchor|
        assert_includes output.lines.map(&:strip), "guide.md: missing Markdown anchor #{anchor}"
      end
      refute_includes output, "missing.md"
      assert_match(/missing Markdown anchor target\.md#not-a-heading/, output)
      assert_match(/missing Markdown anchor #missing/, output)
      assert_match(/guide\.md:\d+: invalid Bash example/, output)
    end
  end

  def test_shared_cunit_gate_requires_a_complete_run
    Dir.mktmpdir do |root|
      log = File.join(root, "cunit.log")
      checker = File.join(ROOT, "scripts/check_cunit_summary.sh")
      File.write(log, "1:                tests      4      4      4      0        0\n")
      output, status = Open3.capture2e(ASCII, "bash", checker, log)
      assert status.success?, output
      assert_includes output, "4/4 CUnit tests"

      File.write(log, "               tests      4      1      1      0        0\n")
      output, status = Open3.capture2e(ASCII, "bash", checker, log)
      refute status.success?, output
      assert_match(/Ran=1 does not match Total=4/, output)
      output, status = Open3.capture2e(ASCII, "bash", checker, log, "--focused")
      assert status.success?, output
      assert_includes output, "1/4 CUnit tests selected"

      ["tests      0      0      0      0        0\n", "tests      4      4      3      1        0\n",
       "tests      4      4      3      0        0\n", "100% tests passed\n"].each do |summary|
        File.write(log, summary)
        output, status = Open3.capture2e(ASCII, "bash", checker, log)
        refute status.success?, output
        assert_includes output, "CUnit gate failed:"
      end
    end
  end

  def test_pr_range_checks_only_candidate_commit_subjects
    with_c_style_checkout("int value;\n") do |root|
      base, status = Open3.capture2e("git", "rev-parse", "HEAD", chdir: root)
      assert status.success?, base
      base = base.strip
      checker = File.join(ROOT, "harness/scripts/check_change_range.rb")
      output, status = Open3.capture2e(ASCII, RbConfig.ruby, checker, base, base, "dev/sample", chdir: root)
      assert status.success?, output

      git = ["git", "-C", root, "-c", "user.name=Harness Test", "-c", "user.email=harness@example.test",
             "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm"]
      assert system(*git, "[=]: 验证 candidate")
      head, status = Open3.capture2e("git", "rev-parse", "HEAD", chdir: root)
      assert status.success?, head
      output, status = Open3.capture2e(ASCII, RbConfig.ruby, checker, base, head.strip, "dev/sample", chdir: root)
      assert status.success?, output
      assert_includes output, "1 commit"

      assert system(*git, "Malformed subject 缺少前缀")
      head, status = Open3.capture2e("git", "rev-parse", "HEAD", chdir: root)
      assert status.success?, head
      output, status = Open3.capture2e(ASCII, RbConfig.ruby, checker, base, head.strip, "main", chdir: root)
      refute status.success?, output
      assert_match(/invalid development branch/, output)
      output, status = Open3.capture2e(ASCII, RbConfig.ruby, checker, base, head.strip, "dev/sample", chdir: root)
      refute status.success?, output
      assert_includes output.force_encoding("UTF-8"), "invalid commit subject: Malformed subject 缺少前缀"
    end
  end

  def test_case_804_probe_loss_verdict
    runner = File.join(ROOT, "tests/case_test/congestion/core.sh")
    Dir.mktmpdir("case804") do |dir|
      env = {
        "CASE_TEST_WORK_DIR" => dir, "CASE_TEST_CASE" => "804",
        "CASE_TEST_CLIENT_BIN" => "sh client.sh", "CASE_TEST_SERVER_BIN" => "true",
        "CASE_TEST_SERVER_WAIT" => "0", "CASE_TEST_PORT" => ""
      }
      File.write(File.join(dir, "client.sh"), <<~SH)
        cat fixture > clog
        echo '>>>>>>>> pass:1'
      SH
      fixture = File.join(dir, "fixture")
      log = <<~LOG
        |pkt_num:46|enc_size:1452|pkt_type:SHORT_HEADER|
        |PMTUD probe lost|pns:2|pkt_num:46|
        |pkt_num:59|enc_size:%d|pkt_type:SHORT_HEADER|
        |mark lost|pns:2|pkt_num:59|po_sent_time:700|
        |OnLostDetection|largest_lost sent time: 700|
      LOG
      # The same ordinary-loss record is valid at the path MTU and invalid
      # one byte above it, even when another probe was handled correctly.
      {1300 => true, 1301 => false}.each do |size, expected|
        File.write(fixture, format(log, size))
        output, status = Open3.capture2e(env, "bash", runner)
        assert status.success? == expected, "datagram size #{size}: #{output}"
        assert_includes output, "|mark lost|pns:2|pkt_num:59|" unless expected
      end

      File.write(fixture, format(log, 1300))
      awk = File.join(dir, "awk")
      File.write(awk, "#!/bin/sh\nexit 2\n")
      File.chmod(0o755, awk)
      output, status = Open3.capture2e(env.merge("PATH" => "#{dir}:#{ENV.fetch('PATH')}"),
                                       "bash", runner)
      refute status.success?, output
      assert_includes output, "probe_status:2"
    end
  end

  def test_xqc_build_builds_in_its_build_directory_or_stops
    Dir.mktmpdir("xqc-build") do |root|
      FileUtils.cp(File.join(ROOT, "xqc_build.sh"), root)
      kept = %w[include third_party].map { |dir| File.join(root, dir, "kept") }
      kept.each do |path|
        FileUtils.mkdir_p(File.dirname(path))
        File.write(path, "")
      end
      # The cmake stub records where it runs and its source directory.
      bin = File.join(root, "bin")
      log = File.join(root, "cmake.log")
      FileUtils.mkdir_p(bin)
      File.write(File.join(bin, "cmake"), "#!/bin/sh\nfor src; do :; done\necho \"$PWD $src\" >> \"#{log}\"\n")
      File.write(File.join(bin, "make"), "#!/bin/sh\nexit 0\n")
      File.chmod(0o755, File.join(bin, "cmake"), File.join(bin, "make"))
      env = {"PATH" => "#{bin}:#{ENV.fetch('PATH')}", "ANDROID_NDK" => root}
      build = lambda do |build_dir|
        Open3.capture2e(env, "bash", File.join(root, "xqc_build.sh"), "android", build_dir, "artifacts",
                        File.join(root, "include"), "libssl.a;libcrypto.a", chdir: root)
      end

      # An absolute build directory, one cmake run for each Android ABI
      output, status = build.call(File.join(root, "out"))
      assert status.success?, output
      assert_equal "#{File.join(root, 'out')} #{root}\n" * 2, File.read(log)
      kept.each { |path| assert File.exist?(path), "#{path} deleted: #{output}" }

      # A build directory that cannot be made and entered
      File.delete(log)
      output, status = build.call("missing/out")
      assert_equal 1, status.exitstatus
      refute File.exist?(log), output
      kept.each { |path| assert File.exist?(path), "#{path} deleted: #{output}" }
    end
  end

  private

  def assert(condition, message = "Expected condition to be true")
    raise message unless condition
  end

  def refute(condition, message = "Expected condition to be false")
    assert(!condition, message)
  end

  def assert_equal(expected, actual)
    assert(expected == actual, "Expected #{expected.inspect}, got #{actual.inspect}")
  end

  def assert_empty(actual, message = nil)
    assert(actual.empty?, message || "Expected an empty collection, got #{actual.inspect}")
  end

  def assert_includes(actual, item)
    assert(actual.include?(item), "Expected #{actual.inspect} to include #{item.inspect}")
  end

  def refute_includes(actual, item)
    refute(actual.include?(item), "Expected #{actual.inspect} to exclude #{item.inspect}")
  end

  def assert_match(pattern, actual)
    assert(pattern.match(actual), "Expected #{actual.inspect} to match #{pattern.inspect}")
  end

  def refute_match(pattern, actual)
    refute(pattern.match(actual), "Expected #{actual.inspect} to exclude #{pattern.inspect}")
  end

  def with_c_style_checkout(source, files: {})
    Dir.mktmpdir("xquic-style") do |root|
      assert system("git", "-C", root, "init", "-q", "--template=")
      File.write(File.join(root, "sample.c"), source)
      files.each do |path, content|
        path = File.join(root, path)
        FileUtils.mkdir_p(File.dirname(path))
        File.write(path, content)
      end
      FileUtils.cp(File.join(ROOT, ".clang-format"), root)
      assert system("git", "-C", root, "add", "--", "sample.c", *files.keys)
      assert system("git", "-C", root, "-c", "user.name=Harness Test", "-c",
                    "user.email=harness@example.test", "-c", "commit.gpgsign=false", "commit", "-qm", "Base")
      yield root
    end
  end

  def with_log_format_checkout(files)
    Dir.mktmpdir("xquic-log-format") do |root|
      assert system("git", "-C", root, "init", "-q", "--template=")
      files.each do |path, content|
        path = File.join(root, path)
        FileUtils.mkdir_p(File.dirname(path))
        File.write(path, content)
      end
      assert system("git", "-C", root, "add", "--", *files.keys)
      yield root
    end
  end

  def run_log_format(root, env = ASCII)
    Open3.capture2e(env, RbConfig.ruby, File.join(ROOT, "harness/scripts/check_log_format.rb"), root)
  end

  def run_c_style(root, replacements = "", formatter: File.join(root, "formatter"), version: "18.1.8")
    if formatter == File.join(root, "formatter")
      File.write(formatter, <<~SHELL)
        #!/bin/sh
        if [ "$1" = "--version" ]; then
          printf '%s\\n' 'clang-format version #{version}'
          exit 0
        fi
        cat >/dev/null
        printf '%s' "$FORMAT_OUTPUT"
      SHELL
      File.chmod(0o755, formatter)
    end
    env = ASCII.merge("CLANG_FORMAT" => formatter, "FORMAT_OUTPUT" => "<replacements>#{replacements}</replacements>")
    Open3.capture2e(env, RbConfig.ruby, File.join(ROOT, "harness/scripts/check_c_style.rb"), "HEAD", chdir: root)
  end

  def with_fixture(prefix = "harness-test")
    Dir.mktmpdir(prefix) do |root|
      %w[docs harness/scripts harness/skills/check src tests/unittest].each do |dir|
        FileUtils.mkdir_p(File.join(root, dir))
      end
      Dir[File.join(ROOT, "harness/scripts/*.rb")].each do |path|
        FileUtils.cp(path, File.join(root, "harness/scripts"))
      end
      {
        "CMakeLists.txt" => "option(XQC_ENABLE_FIXTURE \"Fixture\" OFF)\n",
        "docs/style.md" => "Style.\n",
        "docs/contract.md" => "Contract.\n",
        "src/feature.c" => "/* fixture */\n",
        "tests/unittest/main.c" => "/* café */\n",
        "harness/skills/check/SKILL.md" => "---\nname: check\ndescription: Use when verifying café.\n---\nSkill body.\n",
        "harness/routing.yml" => <<-YAML
          version: 4
          tasks:
            docs:
              when: Edit docs
              module_context: references
              read: [docs/style.md]
            test:
              when: Verify behavior
              read: [docs/style.md]
              skills: [check]
          modules:
            transport:
              paths: [src/*]
              submodules:
                feature:
                  paths: [src/feature.c]
                  read: [docs/contract.md]
                  validation: {level: targeted}
                  update_when:
                    changed: [docs/contract.md]
        YAML
      }.each { |path, text| File.write(File.join(root, path), text) }
      yield root
    end
  end

  def run_context(root, *args)
    Open3.capture2e(ASCII, RbConfig.ruby, File.join(root, "harness/scripts/context.rb"), *args,
                    binmode: true)
  end

  def select_context(root, *args)
    output, status = run_context(root, *args)
    assert status.success?, output
    JSON.parse(output.force_encoding(Encoding::UTF_8))
  end

  def assert_cli_error(root, pattern, *args)
    output, status = run_context(root, *args)
    refute status.success?, output
    assert_match pattern, output
  end
end

exit(HarnessTest.new.run)
