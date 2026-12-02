# frozen_string_literal: true

require "fileutils"
require "json"
require "minitest/autorun"
require "open3"
require "rbconfig"
require "tmpdir"
require "yaml"

class HarnessTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)
  ASCII = {"LC_ALL" => "C", "LANG" => "C", "RUBYOPT" => "-EUS-ASCII"}.freeze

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
    ["Mandatory Preflight", "Sources of Truth", "Change Rules", "Done Evidence"].each do |section|
      assert_includes headings, "## #{section}"
    end
    refute_includes guide, "CONTRIBUTING.md"
    %w[README.md coding.md validation.md case-ids.md delivery.md].each do |name|
      assert_match(%r{\]\(harness/development/#{Regexp.escape(name)}(?:#[^)]+)?\)}, guide)
    end
  end

  def test_project_tasks_disclose_their_development_constraints
    workflow = "harness/development/README.md"
    coding = "harness/development/coding.md"
    validation = "harness/development/validation.md"
    delivery = "harness/development/delivery.md"
    {
      "code" => [workflow, coding, validation],
      "docs" => [coding],
      "build" => [validation],
      "test" => [validation],
      "pr" => [delivery, validation],
      "pr-review" => [delivery, validation],
    }.each do |task, required|
      read = select_context(ROOT, "--task", task).fetch("read")
      assert_empty required - read, "#{task} is missing required development context"
      refute_includes read, "CONTRIBUTING.md"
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
      manifest["modules"]["transport"]["require"] = ["docs/contract.md"]
      manifest["test_routing"] = {}
      File.write(path, YAML.dump(manifest))
      output, status = Open3.capture2e(ASCII, RbConfig.ruby,
                                      File.join(ROOT, "harness/scripts/harness_manifest_check.rb"), root)
      refute status.success?, output
      assert_match(/unknown skill missing/, output)
      assert_match(/unknown field.*require/, output)
      assert_match(/test_routing\.case_manifest: repository path must be a string/, output)
    end
  end

  def test_static_gate_reads_utf8_under_ascii_locale
    output, status = Open3.capture2e(ASCII, "bash", "harness/scripts/xqc_harness_check.sh", chdir: ROOT)
    assert status.success?, output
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

  private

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
    Open3.capture2e(ASCII, RbConfig.ruby, File.join(root, "harness/scripts/context.rb"), *args)
  end

  def select_context(root, *args)
    output, status = run_context(root, *args)
    assert status.success?, output
    JSON.parse(output)
  end

  def assert_cli_error(root, pattern, *args)
    output, status = run_context(root, *args)
    refute status.success?, output
    assert_match pattern, output
  end
end
