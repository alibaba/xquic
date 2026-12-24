#!/usr/bin/env ruby
# frozen_string_literal: true

require "fileutils"
require "io/wait"
require "open3"
require "rbconfig"
require "yaml"

root = ARGV.shift || abort("usage: architecture_check.rb <repo-root> [--ownership|--runner-syntax|--case-exit-selftest|--parallel-selftest|--run-dir-selftest|--case-filter-run-dir-selftest|--case-filter-missing-selftest|--case-filter-id-selftest|--event-dedupe-selftest|--coverage-mismatch-selftest|--build-gate-selftest|--parallel-budget-selftest|--parallel-failure-selftest|--case-timeout-selftest|--server-stop-selftest|--server-owner-selftest|--server-stop-exit-selftest|--server-setup-exit-selftest|--server-clean-stop-selftest|--port-cleanup-selftest|--shard-kill-selftest|--shard-orphan-selftest|--timeout-missing-selftest|--background-fd-selftest|--watchdog-selftest|--wait-for-log-selftest|--binary-log-selftest|--all]")
modes = ARGV.empty? ? ["--all"] : ARGV

def run!(env, *cmd)
  output, status = Open3.capture2e(env, *cmd)
  raise "command failed: #{cmd.join(" ")}\n#{output}" unless status.success?

  output
end

def parse_key_values(text)
  text.lines.each_with_object({}) do |line, values|
    key, value = line.chomp.split("=", 2)
    values[key] = value if value
  end
end

def native_cases(root, group)
  output = run!(
    {
      "CASE_TEST_DISCOVER" => "1",
      "CASE_TEST_GROUP" => group.fetch("id").to_s,
      "CASE_TEST_MODULE" => group.fetch("module").to_s,
      "CASE_TEST_FEATURE" => group.fetch("feature", "").to_s
    },
    "bash", File.join(root, group.fetch("runner"))
  )

  output.lines.each_with_object([]) do |line, cases|
    fields = line.chomp.split("\t")
    next unless fields[0] == "native_case"

    cases << fields[4]
  end
end

# test_server line-buffers its stdout itself. stdbuf would only preload its
# library, before the ASan runtime: an ASan build that uses the shared
# runtime, GCC's default, then aborts at startup.
def stdbuf_violations(runner, lines)
  lines.each_with_index.each_with_object([]) do |(line, index), violations|
    next if line.lstrip.start_with?("#")
    next unless line.match?(/(?:^|[\s;&|(`])stdbuf\s/)

    violations << "#{runner}:#{index + 1}:stdbuf makes ASan builds abort: #{line.strip}"
  end
end

# case_test_stop_server stops the server that case_test_start_server or
# case_test_record_server recorded, and a stop timeout fails the case that
# started it. A runner that sets the server's PID itself leaves it to no case.
def server_pid_violations(runner, lines)
  lines.each_with_index.each_with_object([]) do |(line, index), violations|
    next if line.lstrip.start_with?("#")
    next unless line.match?(/(?:^|[\s;&|(`])CASE_TEST_SERVER_(?:PID|OWNER)=/)

    violations << "#{runner}:#{index + 1}:record the server with case_test_record_server: #{line.strip}"
  end
end

def ownership(root)
  output = run!({}, "bash", File.join(root, "scripts/case_test.sh"), "--inventory")
  values = parse_key_values(output)

  unless values["unmatched_total"] == "0"
    raise "native ownership has unmatched cases\n#{output}"
  end

  unless values["repeated_total"] == "0"
    raise "native ownership has repeated cases\n#{output}"
  end

  puts "ownership=pass"
  puts "case_total=#{values.fetch("case_total")}"
  puts "matched_total=#{values.fetch("matched_total")}"
  puts "unmatched_total=#{values.fetch("unmatched_total")}"
  puts "repeated_total=#{values.fetch("repeated_total")}"
end

# An exit command: exit at the start of a command, alone or with arguments.
EXIT_COMMAND = /(?:\A|[;&|(){`]|\b(?:then|else|do)\s)\s*exit(?![^\s;&|)}`])/

# Quoted text, backslash escapes, and comments in shell code.
SHELL_TEXT = /'[^']*'|"(?:[^"\\]|\\.)*"|\\.|(?<![^\s;&|()<>])#[^\n]*/m

# Returns the shell code of each line with quoted text masked and comments
# removed, so that the exit of a quoted awk program is not a shell exit.
def shell_code_lines(lines)
  lines.join.gsub(SHELL_TEXT) do |text|
    if text.start_with?("#")
      ""
    elsif text == "\\\n"
      "x\nx "
    else
      text.gsub(/[^\n]/, "x")
    end
  end.lines
end

# Returns the parenthesis depth before each character of a line of shell
# code that starts at depth, then the depth at the end of the line.
def paren_depths(code, depth)
  code.each_char.each_with_object([depth]) do |char, depths|
    depth += 1 if char == "("
    depth = [depth - 1, 0].max if char == ")"
    depths << depth
  end
end

# Returns the indexes of the lines that run an exit command outside any
# parentheses: an exit inside ( ... ) or $( ... ) ends only that subshell.
# Ruby 2.6, the system Ruby of macOS, has no filter_map.
def exit_command_indexes(lines)
  depth = 0
  shell_code_lines(lines).each_with_index.each_with_object([]) do |(code, index), indexes|
    depths = paren_depths(code, depth)
    depth = depths.last
    indexes << index if code.to_enum(:scan, EXIT_COMMAND).any? { depths[Regexp.last_match.end(0) - 1].zero? }
  end
end

def runner_syntax(root)
  manifest = YAML.load_file(
    ENV.fetch("CASE_TEST_MANIFEST", File.join(root, "tests/case_test/manifest.yml"))
  )
  owners = Hash.new { |hash, key| hash[key] = [] }
  forbidden_helper_defs = [
    /^\s*(?:function\s+)?(?:clear_log|grep_err_log|case_print_result)\s*\(\s*\)/,
    /^\s*(?:BUILD_DIR|CASE_TEST_WORK_DIR|CASE_TEST_PORT_ARG|CLIENT_BIN|SERVER_BIN)=/,
    /^#!\/bin\/bash/
  ]

  manifest.fetch("groups").each do |group|
    runner = File.join(root, group.fetch("runner"))
    lines = File.readlines(runner)
    violations = []
    lines.each_with_index do |line, index|
      line_number = index + 1
      next if line_number == 1 && line.start_with?("#!/bin/bash")
      next unless forbidden_helper_defs.any? { |pattern| line.match?(pattern) }

      violations << "#{group.fetch("runner")}:#{line_number}:#{line.strip}"
    end

    violations.concat(stdbuf_violations(group.fetch("runner"), lines))
    violations.concat(server_pid_violations(group.fetch("runner"), lines))

    discovery_index = lines.rindex { |line| line.include?("if case_test_is_discovery; then") }
    if discovery_index.nil?
      violations << "#{group.fetch("runner")}: missing case_test_is_discovery entrypoint"

    else
      allowed_entrypoint = [
        /^if case_test_is_discovery; then$/,
        /^case_test_run$/,
        /^exit 0$/,
        /^fi$/,
        /^if \[\[ "\$\{CASE_TEST_GENERATE_ONLY:-0\}" = "1" \]\]; then$/,
        /^case_test_enter_work_dir$/,
        /^trap 'case_test_stop_server; case_test_cleanup_udp_port' EXIT$/,
        /^case_test_require_sudo$/
      ]

      lines[(discovery_index + 1)..].to_a.each_with_index do |line, offset|
        stripped = line.strip
        next if stripped.empty?
        next if allowed_entrypoint.any? { |pattern| stripped.match?(pattern) }

        line_number = discovery_index + offset + 2
        violations << "#{group.fetch("runner")}:#{line_number}:unexpected entrypoint statement: #{stripped}"
      end
    end

    # Cases run in the runner's shell: exit there ends the group, and the
    # failed case and every later case then have no result.
    exit_command_indexes(lines[0...(discovery_index || lines.length)]).each do |index|
      violations << "#{group.fetch("runner")}:#{index + 1}:exit ends the group runner; " \
                    "report the case result instead: #{lines[index].strip}"
    end

    unless violations.empty?
      raise "runner violates native runner structure:\n#{violations.join("\n")}"
    end

    run!({}, "bash", "-n", runner)
    names = native_cases(root, group)
    names.each do |name|
      if name.include?(",")
        raise "case names must not contain commas because runner maps use comma-separated case filters: #{group.fetch("id")}:#{name}"
      end
    end
    names.each { |name| owners[name] << group.fetch("id") }
    puts "runner=#{group.fetch("id")} case_count=#{names.length}"
  end

  repeated = owners.select { |_name, group_ids| group_ids.length > 1 }
  raise "native case registrations are repeated: #{repeated.inspect}" unless repeated.empty?

  puts "runner_syntax=pass"
  puts "registered_cases=#{owners.length}"
end

def case_exit_selftest(root)
  work_dir = File.join(root, "build/case_test_arch_check_case_exit")
  FileUtils.rm_rf(work_dir)
  FileUtils.mkdir_p(work_dir)

  manifest_path = File.join(work_dir, "manifest.yml")
  runner_path = File.join(work_dir, "selftest_case_exit.sh")
  runner = <<~SH
    #!/bin/bash
    set -u
    source #{File.join(root, "tests/case_test/lib/common.sh").inspect}
    case_test_group "selftest.case_exit"
    selftest_bare_exit()
    {
        # awk's exit ends the awk program, not the group runner
        # exit in a subshell ends only the subshell
        ( cd . || exit 1 )
        if awk '
            /pass/ { found = 1; exit }
            END { exit !found }
        ' stdlog; then
            echo "selftest.bare_exit ...>>>>>>>> pass:1"
            case_print_result "selftest.bare_exit" "pass"
        else
            echo "selftest.bare_exit ...>>>>>>>> pass:0"
            case_print_result "selftest.bare_exit" "fail"
            exit
        fi
    }
    selftest_exit_status()
    {
        if grep -q "pass" stdlog; then
            echo "selftest.exit_status ...>>>>>>>> pass:1"
            case_print_result "selftest.exit_status" "pass"
        else
            echo "selftest.exit_status ...>>>>>>>> pass:0"
            case_print_result "selftest.exit_status" "fail"
            exit 1
        fi
    }
    case_test_case "selftest.bare_exit" --id native --mode self-reporting --run selftest_bare_exit
    case_test_case "selftest.exit_status" --id native --mode self-reporting --run selftest_exit_status
    if case_test_is_discovery; then
        case_test_run
        exit 0
    fi
    case_test_run
  SH
  File.write(runner_path, runner)

  manifest = {
    "version" => 1,
    "groups" => [
      {
        "id" => "selftest.case_exit",
        "module" => "common",
        "source_paths" => ["README.md"],
        "runner" => "build/case_test_arch_check_case_exit/selftest_case_exit.sh",
        "execution" => "implemented",
        "port_offset" => 0
      }
    ]
  }
  File.write(manifest_path, manifest.to_yaml)

  env = { "CASE_TEST_MANIFEST" => manifest_path }
  check = [
    RbConfig.ruby, File.join(root, "tests/case_test/lib/architecture_check.rb"),
    root, "--runner-syntax"
  ]
  output, status = Open3.capture2e(env, *check)

  raise "case exit selftest unexpectedly passed\n#{output}" if status.success?

  exits = ["exit", "exit 1"]
  expected = exits.map { |statement| runner.lines.index { |line| line.strip == statement } + 1 }
  reported = output.scan(/selftest_case_exit\.sh:(\d+):/).flatten.map(&:to_i)
  unless reported == expected
    raise "case exit selftest reported lines #{reported.inspect}, expected #{expected.inspect}\n#{output}"
  end

  File.write(runner_path, runner.lines.reject { |line| exits.include?(line.strip) }.join)
  output, status = Open3.capture2e(env, *check)
  raise "case exit selftest rejected a runner without exit\n#{output}" unless status.success?

  puts "case_exit_selftest=pass"
end

# The case runner and the EXIT trap of a group runner clean up the UDP port
# of the group: case_test_cleanup_udp_port signals every process that lsof
# finds on it. The self-tests run their groups on fixed ports, which another
# program can hold, and their servers bind none: their case runs find first
# an lsof that lists no process, so that neither cleanup signals one.
def runner_env(root, env)
  stub_dir = File.join(root, "build/case_test_arch_check_lsof")
  stub = File.join(stub_dir, "lsof")
  unless File.executable?(stub)
    FileUtils.mkdir_p(stub_dir)
    File.write(stub, "#!/bin/sh\nexit 1\n")
    FileUtils.chmod("+x", stub)
  end
  path = env.fetch("PATH") { ENV.fetch("PATH", "") }
  env.merge("PATH" => [stub_dir, path].join(File::PATH_SEPARATOR))
end

def write_selftest_runner(path, root, group_id, trace_path = nil, result: "pass")
  body = if trace_path
    <<~SH
      selftest_run()
      {
          printf 'start\\t#{group_id}\\t%s\\t%s\\t%s\\n' "${CASE_TEST_PORT}" "${CASE_TEST_WORK_DIR}" "$(date +%s)" >> #{trace_path}
          sleep 1
          printf 'end\\t#{group_id}\\t%s\\t%s\\t%s\\n' "${CASE_TEST_PORT}" "${CASE_TEST_WORK_DIR}" "$(date +%s)" >> #{trace_path}
          echo "#{group_id} ...>>>>>>>> pass:1"
          case_print_result "#{group_id}" "pass"
      }
    SH
  else
    <<~SH
      selftest_run()
      {
          echo "#{group_id} ...>>>>>>>> pass:#{result == "pass" ? "1" : "0"}"
          case_print_result "#{group_id}" "#{result}"
      }
    SH
  end

  File.write(path, <<~SH)
    #!/bin/bash
    set -u
    source #{File.join(root, "tests/case_test/lib/common.sh").inspect}
    case_test_group #{group_id.inspect}
    case_test_case #{group_id.inspect} --id native --mode self-reporting --run selftest_run
    if case_test_is_discovery; then
        case_test_run
        exit 0
    fi
    #{body}
    case_test_run
  SH
  FileUtils.chmod("+x", path)
end

def parallel_selftest(root)
  work_dir = File.join(root, "build/case_test_arch_check")
  FileUtils.rm_rf(work_dir)
  FileUtils.mkdir_p(work_dir)

  trace_path = File.join(work_dir, "trace.log")
  manifest_path = File.join(work_dir, "manifest.yml")
  groups = %w[selftest.alpha selftest.beta selftest.gamma]

  groups.each do |group_id|
    runner_path = File.join(work_dir, "#{group_id.tr(".", "_")}.sh")
    write_selftest_runner(runner_path, root, group_id, trace_path)
  end

  manifest = {
    "version" => 1,
    "groups" => groups.map do |group_id|
      {
        "id" => group_id,
        "module" => "common",
        "source_paths" => ["README.md"],
        "runner" => "build/case_test_arch_check/#{group_id.tr(".", "_")}.sh",
        "execution" => "implemented",
        "port_offset" => groups.index(group_id)
      }
    end
  }
  File.write(manifest_path, manifest.to_yaml)

  started_at = Time.now
  output = run!(
    runner_env(root, "CASE_TEST_MANIFEST" => manifest_path, "CASE_TEST_PORT_BASE" => "19000"),
    "bash", File.join(root, "scripts/case_test.sh"),
    "--execute", "--parallel", "--jobs", "3", "--module", "common"
  )
  elapsed = Time.now - started_at
  trace = File.read(trace_path).lines.map { |line| line.chomp.split("\t") }

  starts = trace.select { |fields| fields[0] == "start" }
  ends = trace.select { |fields| fields[0] == "end" }
  ports = starts.map { |fields| fields[2] }
  work_dirs = starts.map { |fields| fields[3] }
  first_end_index = trace.index { |fields| fields[0] == "end" }
  starts_before_first_end = trace[0...first_end_index].count { |fields| fields[0] == "start" }

  raise "expected 3 starts, got #{starts.length}\n#{trace.inspect}" unless starts.length == 3
  raise "expected 3 ends, got #{ends.length}\n#{trace.inspect}" unless ends.length == 3
  raise "ports are not unique: #{ports.inspect}" unless ports.uniq.length == 3
  raise "work dirs are not unique: #{work_dirs.inspect}" unless work_dirs.uniq.length == 3
  unless first_end_index && starts_before_first_end > 1
    raise "runners did not overlap before first completion\n#{trace.inspect}"
  end

  puts "parallel_selftest=pass"
  puts "elapsed_seconds=#{format("%.3f", elapsed)}"
  puts "scheduled_groups=#{groups.length}"
  puts "starts_before_first_end=#{starts_before_first_end}"
  puts "ports=#{ports.join(",")}"
  puts output
end

def run_dir_selftest(root)
  work_dir = File.join(root, "build/case_test_arch_check_run_dir")
  FileUtils.rm_rf(work_dir)
  FileUtils.mkdir_p(work_dir)

  trace_path = File.join(work_dir, "trace.log")
  manifest_path = File.join(work_dir, "manifest.yml")
  runner_path = File.join(work_dir, "selftest_same_group.sh")
  write_selftest_runner(runner_path, root, "selftest.same_group", trace_path)

  manifest = {
    "version" => 1,
    "groups" => [
      {
        "id" => "selftest.same_group",
        "module" => "common",
        "source_paths" => ["README.md"],
        "runner" => "build/case_test_arch_check_run_dir/selftest_same_group.sh",
        "execution" => "implemented",
        "port_offset" => 0
      }
    ]
  }
  File.write(manifest_path, manifest.to_yaml)

  outputs = [File.join(work_dir, "run1.out"), File.join(work_dir, "run2.out")]
  pids = [
    Process.spawn(
      runner_env(root, "CASE_TEST_MANIFEST" => manifest_path, "CASE_TEST_PORT_BASE" => "19500"),
      "bash", File.join(root, "scripts/case_test.sh"),
      "--execute", "--module", "common",
      out: outputs[0],
      err: [:child, :out]
    ),
    Process.spawn(
      runner_env(root, "CASE_TEST_MANIFEST" => manifest_path, "CASE_TEST_PORT_BASE" => "19600"),
      "bash", File.join(root, "scripts/case_test.sh"),
      "--execute", "--module", "common",
      out: outputs[1],
      err: [:child, :out]
    )
  ]
  statuses = pids.map { |pid| Process.wait2(pid).last }
  combined = outputs.map { |path| File.read(path) }.join("\n")
  failed = statuses.reject(&:success?)
  raise "run-dir selftest command failed\n#{combined}" unless failed.empty?

  trace = File.read(trace_path).lines.map { |line| line.chomp.split("\t") }
  starts = trace.select { |fields| fields[0] == "start" }
  work_dirs = starts.map { |fields| fields[3] }

  raise "expected two starts, got #{starts.length}\n#{trace.inspect}" unless starts.length == 2
  raise "concurrent invocations reused a work dir: #{work_dirs.inspect}\n#{combined}" unless work_dirs.uniq.length == 2

  puts "run_dir_selftest=pass"
  puts "work_dirs=#{work_dirs.join(",")}"
end

def case_filter_run_dir_selftest(root)
  work_dir = File.join(root, "build/case_test_arch_check_case_run_dir")
  FileUtils.rm_rf(work_dir)
  FileUtils.mkdir_p(work_dir)

  trace_path = File.join(work_dir, "trace.log")
  manifest_path = File.join(work_dir, "manifest.yml")
  runner_path = File.join(work_dir, "selftest_cases.sh")
  File.write(runner_path, <<~SH)
    #!/bin/bash
    set -u
    source #{File.join(root, "tests/case_test/lib/common.sh").inspect}
    case_test_group "selftest.case_run_dir"
    selftest_one()
    {
        printf 'case\\tone\\t%s\\n' "${CASE_TEST_WORK_DIR}" >> #{trace_path}
        echo "selftest.one ...>>>>>>>> pass:1"
        case_print_result "selftest.one" "pass"
    }
    selftest_two()
    {
        printf 'case\\ttwo\\t%s\\n' "${CASE_TEST_WORK_DIR}" >> #{trace_path}
        echo "selftest.two ...>>>>>>>> pass:1"
        case_print_result "selftest.two" "pass"
    }
    case_test_case "selftest.one" --id native --mode self-reporting --run selftest_one
    case_test_case "selftest.two" --id native --mode self-reporting --run selftest_two
    if case_test_is_discovery; then
        case_test_run
        exit 0
    fi
    case_test_run
  SH
  FileUtils.chmod("+x", runner_path)

  manifest = {
    "version" => 1,
    "groups" => [
      {
        "id" => "selftest.case_run_dir",
        "module" => "common",
        "source_paths" => ["README.md"],
        "runner" => "build/case_test_arch_check_case_run_dir/selftest_cases.sh",
        "execution" => "implemented",
        "port_offset" => 0
      }
    ]
  }
  File.write(manifest_path, manifest.to_yaml)

  output = run!(
    runner_env(root, "CASE_TEST_MANIFEST" => manifest_path, "CASE_TEST_PORT_BASE" => "19700"),
    "bash", File.join(root, "scripts/case_test.sh"),
    "--execute", "--group", "selftest.case_run_dir",
    "--case", "selftest.one", "--case", "selftest.two"
  )

  trace = File.read(trace_path).lines.map { |line| line.chomp.split("\t") }
  work_dirs = trace.select { |fields| fields[0] == "case" }.map { |fields| fields[2] }

  raise "expected two case work dirs, got #{work_dirs.length}\n#{trace.inspect}\n#{output}" unless work_dirs.length == 2
  raise "case filters reused a work dir: #{work_dirs.inspect}\n#{output}" unless work_dirs.uniq.length == 2
  unless output.include?("selftest.case_run_dir/selftest.one/case_test.log") &&
      output.include?("selftest.case_run_dir/selftest.two/case_test.log")
    raise "case-filter logs did not include per-case paths\n#{output}"
  end

  puts "case_filter_run_dir_selftest=pass"
  puts "case_filter_work_dirs=#{work_dirs.join(",")}"
end

def case_filter_missing_selftest(root)
  work_dir = File.join(root, "build/case_test_arch_check_case_missing")
  FileUtils.rm_rf(work_dir)
  FileUtils.mkdir_p(work_dir)

  manifest_path = File.join(work_dir, "manifest.yml")
  runner_path = File.join(work_dir, "selftest_case_missing.sh")
  File.write(runner_path, <<~SH)
    #!/bin/bash
    set -u
    source #{File.join(root, "tests/case_test/lib/common.sh").inspect}
    case_test_group "selftest.case_missing"
    selftest_present()
    {
        echo "selftest.present ...>>>>>>>> pass:1"
        case_print_result "selftest.present" "pass"
    }
    case_test_case "selftest.present" --id native --mode self-reporting --run selftest_present
    if case_test_is_discovery; then
        case_test_run
        exit 0
    fi
    case_test_run
  SH
  FileUtils.chmod("+x", runner_path)

  manifest = {
    "version" => 1,
    "groups" => [
      {
        "id" => "selftest.case_missing",
        "module" => "common",
        "source_paths" => ["README.md"],
        "runner" => "build/case_test_arch_check_case_missing/selftest_case_missing.sh",
        "execution" => "implemented",
        "port_offset" => 0
      }
    ]
  }
  File.write(manifest_path, manifest.to_yaml)

  output, status = Open3.capture2e(
    runner_env(root, "CASE_TEST_MANIFEST" => manifest_path, "CASE_TEST_PORT_BASE" => "19900"),
    "bash", File.join(root, "scripts/case_test.sh"),
    "--execute", "--group", "selftest.case_missing",
    "--case", "selftest.present", "--case", "selftest.absent"
  )

  raise "missing case selftest unexpectedly passed\n#{output}" if status.success?
  unless output.include?("missing_case=selftest.absent")
    raise "missing case selftest did not expose the missing selector\n#{output}"
  end

  puts "case_filter_missing_selftest=pass"
end

def case_filter_id_selftest(root)
  work_dir = File.join(root, "build/case_test_arch_check_case_id")
  FileUtils.rm_rf(work_dir)
  FileUtils.mkdir_p(work_dir)

  trace_path = File.join(work_dir, "trace.log")
  manifest_path = File.join(work_dir, "manifest.yml")
  runner_path = File.join(work_dir, "selftest_case_id.sh")
  File.write(runner_path, <<~SH)
    #!/bin/bash
    set -u
    source #{File.join(root, "tests/case_test/lib/common.sh").inspect}
    case_test_group "selftest.case_id"
    selftest_case()
    {
        printf '%s\\n' "$1" >> #{trace_path}
        echo "$1 ...>>>>>>>> pass:1"
        case_print_result "$1" "pass"
    }
    selftest_first() { selftest_case selftest.first; }
    selftest_second() { selftest_case selftest.second; }
    selftest_third() { selftest_case selftest.third; }
    case_test_case "selftest.first" --id 9101 --mode self-reporting --run selftest_first
    case_test_case "selftest.second" --id native --mode self-reporting --run selftest_second
    case_test_case "selftest.third" --id 9102 --mode self-reporting --run selftest_third
    if case_test_is_discovery; then
        case_test_run
        exit 0
    fi
    case_test_run
  SH
  FileUtils.chmod("+x", runner_path)

  manifest = {
    "version" => 1,
    "groups" => [
      {
        "id" => "selftest.case_id",
        "module" => "common",
        "source_paths" => ["README.md"],
        "runner" => "build/case_test_arch_check_case_id/selftest_case_id.sh",
        "execution" => "implemented",
        "port_offset" => 0
      }
    ]
  }
  File.write(manifest_path, manifest.to_yaml)
  env = runner_env(root, "CASE_TEST_MANIFEST" => manifest_path, "CASE_TEST_PORT_BASE" => "19960")
  case_test = File.join(root, "scripts/case_test.sh")

  plan = parse_key_values(run!(env, "bash", case_test, "--execution-plan",
                               "--case", "9102"))
  unless plan["selected_unique_cases"] == "1" &&
      plan["implemented_group"] == "selftest.case_id case_count=1"
    raise "a case ID did not select its case in the plan\n#{plan.inspect}"
  end

  output = run!(env, "bash", case_test, "--execute", "--case", "9101")
  ran = File.read(trace_path).lines.map(&:chomp)
  raise "a case ID did not run only its case: #{ran.inspect}\n#{output}" unless ran == ["selftest.first"]

  # the placeholder ID of the cases without one selects nothing
  output, status = Open3.capture2e(env, "bash", case_test, "--execute",
                                   "--case", "9101", "--case", "native")
  if status.success? || !output.include?("missing_case=native")
    raise "the native placeholder selected cases\n#{output}"
  end

  puts "case_filter_id_selftest=pass"
end

def event_dedupe_selftest(root)
  work_dir = File.join(root, "build/case_test_arch_check_event_dedupe")
  FileUtils.rm_rf(work_dir)
  FileUtils.mkdir_p(work_dir)

  manifest_path = File.join(work_dir, "manifest.yml")
  runner_path = File.join(work_dir, "selftest_event_dedupe.sh")
  File.write(runner_path, <<~SH)
    #!/bin/bash
    set -u
    source #{File.join(root, "tests/case_test/lib/common.sh").inspect}
    case_test_group "selftest.event_dedupe"
    selftest_run()
    {
        printf 'selftest.event\\tfail\\n' >> "${CASE_TEST_EVENT_FILE}"
        echo "selftest.event ...>>>>>>>> pass:1"
        case_print_result "selftest.event" "pass"
    }
    case_test_case "selftest.event" --id native --mode self-reporting --run selftest_run
    if case_test_is_discovery; then
        case_test_run
        exit 0
    fi
    case_test_run
  SH
  FileUtils.chmod("+x", runner_path)

  manifest = {
    "version" => 1,
    "groups" => [
      {
        "id" => "selftest.event_dedupe",
        "module" => "common",
        "source_paths" => ["README.md"],
        "runner" => "build/case_test_arch_check_event_dedupe/selftest_event_dedupe.sh",
        "execution" => "implemented",
        "port_offset" => 0
      }
    ]
  }
  File.write(manifest_path, manifest.to_yaml)

  output, status = Open3.capture2e(
    runner_env(root, "CASE_TEST_MANIFEST" => manifest_path, "CASE_TEST_PORT_BASE" => "19800"),
    "bash", File.join(root, "scripts/case_test.sh"),
    "--execute", "--module", "common"
  )

  raise "event dedupe selftest unexpectedly passed\n#{output}" if status.success?
  lines = output.lines.grep(/\[case-test:selftest\.event_dedupe\] selftest\.event >>>>>>>> pass:/)
  raise "expected one normalized event line, got #{lines.length}\n#{output}" unless lines.length == 1
  raise "fail event did not win over duplicate pass\n#{output}" unless lines.first.include?("pass:0")

  puts "event_dedupe_selftest=pass"
end

def coverage_mismatch_selftest(root)
  work_dir = File.join(root, "build/case_test_arch_check_coverage_mismatch")
  FileUtils.rm_rf(work_dir)
  FileUtils.mkdir_p(work_dir)

  manifest_path = File.join(work_dir, "manifest.yml")
  runner_path = File.join(work_dir, "selftest_coverage_mismatch.sh")
  File.write(runner_path, <<~SH)
    #!/bin/bash
    set -u
    source #{File.join(root, "tests/case_test/lib/common.sh").inspect}
    case_test_group "selftest.coverage_mismatch"
    selftest_one()
    {
        echo "selftest.one ...>>>>>>>> pass:1"
        case_print_result "selftest.one" "pass"
    }
    selftest_two()
    {
        return 0
    }
    case_test_case "selftest.one" --id native --mode self-reporting --run selftest_one
    case_test_case "selftest.two" --id native --run selftest_two
    if case_test_is_discovery; then
        case_test_run
        exit 0
    fi
    CASE_TEST_CASE="selftest.one"
    case_test_run
  SH
  FileUtils.chmod("+x", runner_path)

  manifest = {
    "version" => 1,
    "groups" => [
      {
        "id" => "selftest.coverage_mismatch",
        "module" => "common",
        "source_paths" => ["README.md"],
        "runner" => "build/case_test_arch_check_coverage_mismatch/selftest_coverage_mismatch.sh",
        "execution" => "implemented",
        "port_offset" => 0
      }
    ]
  }
  File.write(manifest_path, manifest.to_yaml)

  output, status = Open3.capture2e(
    runner_env(root, "CASE_TEST_MANIFEST" => manifest_path, "CASE_TEST_PORT_BASE" => "19920"),
    "bash", File.join(root, "scripts/case_test.sh"),
    "--execute", "--module", "common"
  )

  raise "coverage mismatch selftest unexpectedly passed\n#{output}" if status.success?
  unless output.include?("coverage-mismatch expected=2 actual=1")
    raise "coverage mismatch selftest did not expose expected/actual counts\n#{output}"
  end

  puts "coverage_mismatch_selftest=pass"
end

def build_gate_selftest(root)
  work_dir = File.join(root, "build/case_test_arch_check_build_gate")
  FileUtils.rm_rf(work_dir)
  FileUtils.mkdir_p(work_dir)

  manifest_path = File.join(work_dir, "manifest.yml")
  build_dir = File.join(work_dir, "build_without_cache")
  normal_runner = File.join(work_dir, "selftest_normal.sh")
  gated_runner = File.join(work_dir, "selftest_gated.sh")
  write_selftest_runner(normal_runner, root, "selftest.normal")
  write_selftest_runner(gated_runner, root, "selftest.gated")

  manifest = {
    "version" => 1,
    "max_parallel_jobs" => 2,
    "groups" => [
      {
        "id" => "selftest.normal",
        "module" => "common",
        "source_paths" => ["README.md"],
        "runner" => "build/case_test_arch_check_build_gate/selftest_normal.sh",
        "execution" => "implemented",
        "port_offset" => 0
      },
      {
        "id" => "selftest.gated",
        "module" => "common",
        "feature" => "selftest_feature",
        "requires_cmake" => ["XQC_ENABLE_SELFTEST_FEATURE"],
        "source_paths" => ["README.md"],
        "runner" => "build/case_test_arch_check_build_gate/selftest_gated.sh",
        "execution" => "implemented",
        "port_offset" => 1
      }
    ]
  }
  File.write(manifest_path, manifest.to_yaml)

  output = run!(
    {
      "CASE_TEST_MANIFEST" => manifest_path,
      "XQC_BUILD_DIR" => build_dir
    },
    "bash", File.join(root, "scripts/case_test.sh"),
    "--execution-plan"
  )
  values = parse_key_values(output)

  unless values["implemented_unique_cases"] == "1" &&
      output.include?("implemented_group=selftest.normal case_count=1") &&
      output.include?("skipped_build_group=selftest.gated case_count=1")
    raise "build-gated group was not skipped without CMake evidence\n#{output}"
  end

  output, status = Open3.capture2e(
    {
      "CASE_TEST_MANIFEST" => manifest_path,
      "XQC_BUILD_DIR" => build_dir
    },
    "bash", File.join(root, "scripts/case_test.sh"),
    "--execution-plan", "--group", "selftest.gated"
  )

  raise "explicit build-gated group unexpectedly passed\n#{output}" if status.success?
  unless output.include?("unsupported_group=selftest.gated") &&
      output.include?("requires_cmake=XQC_ENABLE_SELFTEST_FEATURE")
    raise "explicit build-gated group did not expose unsupported reason\n#{output}"
  end

  FileUtils.mkdir_p(build_dir)
  File.write(File.join(build_dir, "CMakeCache.txt"), <<~CACHE)
    XQC_ENABLE_SELFTEST_FEATURE:BOOL=ON
  CACHE

  output = run!(
    {
      "CASE_TEST_MANIFEST" => manifest_path,
      "XQC_BUILD_DIR" => build_dir
    },
    "bash", File.join(root, "scripts/case_test.sh"),
    "--execution-plan"
  )
  values = parse_key_values(output)

  unless values["implemented_unique_cases"] == "2" &&
      output.include?("implemented_group=selftest.normal case_count=1") &&
      output.include?("implemented_group=selftest.gated case_count=1") &&
      !output.include?("skipped_build_group=selftest.gated")
    raise "enabled build-gated group was not included with CMake evidence\n#{output}"
  end

  puts "build_gate_selftest=pass"
end

def parallel_failure_selftest(root)
  work_dir = File.join(root, "build/case_test_arch_check_fail")
  FileUtils.rm_rf(work_dir)
  FileUtils.mkdir_p(work_dir)

  manifest_path = File.join(work_dir, "manifest.yml")
  groups = {
    "selftest.pass" => "pass",
    "selftest.fail" => "fail"
  }

  groups.each do |group_id, result|
    runner_path = File.join(work_dir, "#{group_id.tr(".", "_")}.sh")
    write_selftest_runner(runner_path, root, group_id, nil, result: result)
    File.write(runner_path, File.read(runner_path).sub(
      "selftest_run()\n{\n",
      "selftest_run()\n{\n" \
        "    echo '#{group_id} diagnostic' > \"${CASE_TEST_WORK_DIR}/run_tests.log\"\n"
    ))
  end

  manifest = {
    "version" => 1,
    "groups" => groups.keys.map.with_index do |group_id, index|
      {
        "id" => group_id,
        "module" => "common",
        "source_paths" => ["README.md"],
        "runner" => "build/case_test_arch_check_fail/#{group_id.tr(".", "_")}.sh",
        "execution" => "implemented",
        "port_offset" => index
      }
    end
  }
  File.write(manifest_path, manifest.to_yaml)

  output, status = Open3.capture2e(
    runner_env(root, "CASE_TEST_MANIFEST" => manifest_path, "CASE_TEST_PORT_BASE" => "19100"),
    "bash", File.join(root, "scripts/case_test.sh"),
    "--execute", "--parallel", "--jobs", "2", "--module", "common"
  )

  raise "failure selftest unexpectedly passed\n#{output}" if status.success?
  unless output.include?("[case-test] selftest.fail result=fail") &&
      output.include?("[case-test:selftest.fail] selftest.fail >>>>>>>> pass:0")
    raise "failure selftest did not report failed case\n#{output}"
  end
  unless output.include?("[case-test:selftest.fail:cunit] selftest.fail diagnostic") &&
      !output.include?("selftest.pass diagnostic")
    raise "failure selftest did not preserve isolated CUnit diagnostics\n#{output}"
  end

  puts "parallel_failure_selftest=pass"
end

def case_timeout_selftest(root)
  work_dir = File.join(root, "build/case_test_arch_check_timeout")
  FileUtils.rm_rf(work_dir)
  FileUtils.mkdir_p(work_dir)

  manifest_path = File.join(work_dir, "manifest.yml")
  runner_path = File.join(work_dir, "selftest_timeout.sh")
  after_runner_path = File.join(work_dir, "selftest_after.sh")
  File.write(runner_path, <<~SH)
    #!/bin/bash
    set -u
    source #{File.join(root, "tests/case_test/lib/common.sh").inspect}
    case_test_group "selftest.timeout"
    selftest_run()
    {
        sleep 5
        echo "selftest.timeout ...>>>>>>>> pass:1"
        case_print_result "selftest.timeout" "pass"
    }
    case_test_case "selftest.timeout" --id native --mode self-reporting --run selftest_run
    if case_test_is_discovery; then
        case_test_run
        exit 0
    fi
    case_test_run
  SH
  FileUtils.chmod("+x", runner_path)
  write_selftest_runner(after_runner_path, root, "selftest.after")

  manifest = {
    "version" => 1,
    "groups" => [
      {
        "id" => "selftest.timeout",
        "module" => "common",
        "source_paths" => ["README.md"],
        "runner" => "build/case_test_arch_check_timeout/selftest_timeout.sh",
        "execution" => "implemented",
        "port_offset" => 0
      },
      {
        "id" => "selftest.after",
        "module" => "common",
        "source_paths" => ["README.md"],
        "runner" => "build/case_test_arch_check_timeout/selftest_after.sh",
        "execution" => "implemented",
        "port_offset" => 1
      }
    ]
  }
  File.write(manifest_path, manifest.to_yaml)

  started_at = Time.now
  output, status = Open3.capture2e(
    runner_env(root, "CASE_TEST_MANIFEST" => manifest_path, "CASE_TEST_CASE_TIMEOUT" => "1",
               "CASE_TEST_SHARD_TIMEOUT" => "20", "CASE_TEST_PORT_BASE" => "19300"),
    "bash", File.join(root, "scripts/case_test.sh"),
    "--execute", "--module", "common"
  )
  elapsed = Time.now - started_at

  raise "timeout selftest unexpectedly passed\n#{output}" if status.success?
  raise "case timeout was not reported\n#{output}" unless output.include?("[case-test] case-timeout")
  raise "runner did not continue after timeout\n#{output}" unless output.include?("[case-test] selftest.after result=pass")
  raise "timeout selftest waited for shard timeout\n#{output}" if elapsed >= 8

  puts "case_timeout_selftest=pass"
  puts "elapsed_seconds=#{format("%.3f", elapsed)}"
end

# Runs a group whose case leaves a child that ignores SIGTERM, then a group
# that passes. The case body runs once the child ignores SIGTERM, with its PID
# in child_pid. Returns the runner output and status, the run time, and
# whether the child still runs once the runner has returned.
def sigterm_ignoring_child_selftest(root, name, case_body, env)
  work_dir = File.join(root, "build/case_test_arch_check_#{name}")
  FileUtils.rm_rf(work_dir)
  FileUtils.mkdir_p(work_dir)

  group_id = "selftest.#{name}"
  manifest_path = File.join(work_dir, "manifest.yml")
  runner_path = File.join(work_dir, "selftest_#{name}.sh")
  after_runner_path = File.join(work_dir, "selftest_after.sh")
  pid_path = File.join(work_dir, "child.pid")
  ready_path = File.join(work_dir, "child.ready")
  # The child holds the only write end of this FIFO: its end of file tells
  # that the child exited, without a look at the process table.
  alive_path = File.join(work_dir, "child.alive")
  File.mkfifo(alive_path)
  File.write(runner_path, <<~SH)
    #!/bin/bash
    set -u
    source #{File.join(root, "tests/case_test/lib/common.sh").inspect}
    case_test_group #{group_id.inspect}
    selftest_run()
    {
        mkfifo #{ready_path.inspect}
        bash -c 'trap "" TERM; exec 3> "$1"; echo ready > "$0"; exec sleep 30' \\
            #{ready_path.inspect} #{alive_path.inspect} &
        child_pid="$!"
        read -r _ < #{ready_path.inspect}
        echo "${child_pid}" > #{pid_path.inspect}
    #{case_body.gsub(/^/, "    ")}
        echo "#{group_id} ...>>>>>>>> pass:1"
        case_print_result #{group_id.inspect} "pass"
    }
    case_test_case #{group_id.inspect} --id native --mode self-reporting --run selftest_run
    if case_test_is_discovery; then
        case_test_run
        exit 0
    fi
    case_test_run
  SH
  FileUtils.chmod("+x", runner_path)
  write_selftest_runner(after_runner_path, root, "selftest.after")

  manifest = {
    "version" => 1,
    "groups" => [group_id, "selftest.after"].map.with_index do |id, index|
      {
        "id" => id,
        "module" => "common",
        "source_paths" => ["README.md"],
        "runner" => "build/case_test_arch_check_#{name}/" \
                    "#{id == group_id ? "selftest_#{name}" : "selftest_after"}.sh",
        "execution" => "implemented",
        "port_offset" => index
      }
    end
  }
  File.write(manifest_path, manifest.to_yaml)

  File.open(alive_path, File::RDONLY | File::NONBLOCK) do |alive|
    started_at = Time.now
    output, status = Open3.capture2e(
      runner_env(root, env.merge("CASE_TEST_MANIFEST" => manifest_path)),
      "bash", File.join(root, "scripts/case_test.sh"),
      "--execute", "--module", "common"
    )
    elapsed = Time.now - started_at
    raise "#{name} selftest case did not start its child\n#{output}" unless File.exist?(pid_path)

    # A killed child closes the FIFO at once; one left running would hold it
    # for its 30 seconds.
    child_running = !(alive.wait_readable(10) && alive.read_nonblock(1, exception: false).nil?)
    Process.kill("KILL", File.read(pid_path).to_i) if child_running
    [output, status, elapsed, child_running]
  end
end

def server_stop_selftest(root)
  env = {
    "CASE_TEST_SERVER_STOP_TIMEOUT" => "1",
    "CASE_TEST_SHARD_TIMEOUT" => "60",
    "CASE_TEST_PORT_BASE" => "19500"
  }
  output, status, elapsed, child_running = sigterm_ignoring_child_selftest(
    root, "server_stop",
    <<~SH,
      CASE_TEST_SERVER_PID="${child_pid}"
      case_test_stop_server
    SH
    env
  )

  raise "server stop selftest unexpectedly passed\n#{output}" if status.success?
  raise "server stop timeout was not reported\n#{output}" unless output.include?("[case-test] server-stop-timeout")
  unless output.include?("[case-test:selftest.server_stop] selftest.server_stop >>>>>>>> pass:0")
    raise "case whose server ignored SIGTERM did not fail\n#{output}"
  end
  raise "runner did not continue after the stop\n#{output}" unless output.include?("[case-test] selftest.after result=pass")
  raise "server that ignored SIGTERM still runs\n#{output}" if child_running
  raise "server stop waited for the server to exit by itself\n#{output}" if elapsed >= 20

  server_stop_race_check(root, env)

  puts "server_stop_selftest=pass"
  puts "elapsed_seconds=#{format("%.3f", elapsed)}"
end

# The SIGTERM that the stop sends to its deadline arrives right after the
# deadline killed the server, before the deadline exits: the stop must still
# report the server that it had to kill.
def server_stop_race_check(root, env)
  output, status, _, child_running = sigterm_ignoring_child_selftest(
    root, "server_stop_race",
    <<~SH,
      kill()
      {
          builtin kill "$@"
          # the deadline's SIGKILL: the shell that sends it is the deadline,
          # the parent of sh (bash 3.2 has no BASHPID)
          if [[ "$1" == -KILL && " $* " == *" ${child_pid} "* ]]; then
              builtin kill -TERM "$(exec sh -c 'echo "$PPID"')"
          fi
      }
      CASE_TEST_SERVER_PID="${child_pid}"
      case_test_stop_server
      unset -f kill
    SH
    env
  )

  raise "server stop race selftest unexpectedly passed\n#{output}" if status.success?
  unless output.include?("[case-test] server-stop-timeout")
    raise "server killed at the stop deadline was not reported\n#{output}"
  end
  raise "server that ignored SIGTERM still runs\n#{output}" if child_running
end

# Runs a group of one runner, whose cases body registers and defines. The
# runner starts with options and sets trap after case_test_enter_work_dir, as
# the group runners do. A case can start a server that ignores SIGTERM with
# case_test_start_server "$@" from server_command: it holds the FIFO alive
# open, so that the end of file of alive tells that it exited. Returns the
# case runner output and status, and whether that server still runs.
def server_group_selftest(root, name, body, env, options: "set -u", trap: "")
  work_dir = File.join(root, "build/case_test_arch_check_#{name}")
  FileUtils.rm_rf(work_dir)
  FileUtils.mkdir_p(work_dir)

  group_id = "selftest.#{name}"
  manifest_path = File.join(work_dir, "manifest.yml")
  runner_path = File.join(work_dir, "selftest_#{name}.sh")
  ready_path = File.join(work_dir, "server.ready")
  alive_path = File.join(work_dir, "server.alive")
  File.mkfifo(ready_path)
  File.mkfifo(alive_path)
  File.write(runner_path, <<~SH)
    #!/bin/bash
    #{options}
    source #{File.join(root, "tests/case_test/lib/common.sh").inspect}
    case_test_group #{group_id.inspect}
    server_command=(bash -c 'trap "" TERM; exec 3> "$1"; echo ready > "$0"; exec sleep 30'
        #{ready_path.inspect} #{alive_path.inspect})
    #{body}
    if case_test_is_discovery; then
        case_test_run
        exit 0
    fi
    case_test_enter_work_dir
    #{trap}
    case_test_run
  SH
  FileUtils.chmod("+x", runner_path)

  manifest = {
    "version" => 1,
    "groups" => [
      {
        "id" => group_id,
        "module" => "common",
        "source_paths" => ["README.md"],
        "runner" => "build/case_test_arch_check_#{name}/selftest_#{name}.sh",
        "execution" => "implemented",
        "port_offset" => 0
      }
    ]
  }
  File.write(manifest_path, manifest.to_yaml)

  File.open(alive_path, File::RDONLY | File::NONBLOCK) do |alive|
    output, status = Open3.capture2e(
      runner_env(root, env.merge("CASE_TEST_MANIFEST" => manifest_path, "CASE_TEST_SERVER_WAIT" => "0",
                                 "CASE_TEST_SERVER_STOP_TIMEOUT" => "1", "CASE_TEST_SHARD_TIMEOUT" => "60")),
      "bash", File.join(root, "scripts/case_test.sh"),
      "--execute", "--module", "common"
    )
    # A killed server closes the FIFO at once; one left running would hold
    # it for its 30 seconds.
    server_running = !(alive.wait_readable(10) && alive.read_nonblock(1, exception: false).nil?)
    [output, status, server_running, work_dir]
  end
end

# The commands of a case that starts the server ignoring SIGTERM and waits
# until it ignores it.
SELFTEST_START_SERVER = <<~SH
  case_test_start_server "${server_command[@]}"
  read -r _ < "${server_command[3]}"
SH

# A case leaves its server, which ignores SIGTERM, to the next case of its
# group, which starts its own server with its output sent to /dev/null. The
# stop timeout fails the case that started the server, not the next one, and
# its report is kept.
def server_owner_selftest(root)
  output, status, server_running, = server_group_selftest(
    root, "server_owner",
    <<~SH,
      selftest_first()
      {
      #{SELFTEST_START_SERVER.gsub(/^/, "    ")}}
      selftest_next()
      {
          case_test_start_server true > /dev/null
      }
      case_test_case "selftest.first" --id native --run selftest_first
      case_test_case "selftest.next" --id native --run selftest_next
    SH
    { "CASE_TEST_PORT_BASE" => "19980" }
  )

  raise "server owner selftest unexpectedly passed\n#{output}" if status.success?
  unless output.match?(/\[case-test\] server-stop-timeout group=selftest\.server_owner case=selftest\.first /)
    raise "stop timeout was not reported for the case that started the server\n#{output}"
  end
  unless output.include?("[case-test:selftest.server_owner] selftest.first >>>>>>>> pass:0") &&
         output.include?("[case-test:selftest.server_owner] selftest.next >>>>>>>> pass:1")
    raise "stop timeout failed another case than the one that started the server\n#{output}"
  end
  unless output.match?(/\[case-test\] selftest\.server_owner result=fail exit=0 .* run=2 expected=2 ok=1 fail=1 /)
    raise "group did not run both cases with one failure\n#{output}"
  end
  raise "server that ignored SIGTERM still runs\n#{output}" if server_running

  puts "server_owner_selftest=pass"
end

# The EXIT trap of a runner stops the server that the last case left, and
# then cleans up, also when that stop times out: in a runner whose earlier
# self-reporting case got back the options that the runner had, and in a
# runner that sets errexit itself. The stop timeout fails the case that
# started the server.
def server_stop_exit_selftest(root)
  options = server_stop_exit_check(root, "server_exit", "set -u", "19990")
  raise "server_exit: errexit stayed set after the self-reporting case" if options.include?("e")

  server_stop_exit_check(root, "server_exit_errexit", "set -eu", "19995")

  puts "server_stop_exit_selftest=pass"
end

# Runs the group of server_stop_exit_selftest in a runner that starts with
# options, checks the stop in its EXIT trap, and returns the options that the
# last case ran with.
def server_stop_exit_check(root, name, options, port_base)
  mark_path = File.join(root, "build/case_test_arch_check_#{name}.done")
  options_path = File.join(root, "build/case_test_arch_check_#{name}.options")
  FileUtils.rm_f([mark_path, options_path])
  output, status, server_running, = server_group_selftest(
    root, name,
    <<~SH,
      selftest_reporting()
      {
          echo "selftest.reporting >>>>>>>> pass:1"
      }
      selftest_last()
      {
          echo "$-" > #{options_path.inspect}
      #{SELFTEST_START_SERVER.gsub(/^/, "    ")}}
      case_test_case "selftest.reporting" --id native --mode self-reporting --run selftest_reporting
      case_test_case "selftest.last" --id native --run selftest_last
    SH
    { "CASE_TEST_PORT_BASE" => port_base },
    options: options,
    trap: "trap 'case_test_stop_server; case_test_snapshot_case_logs exit; " \
          "case_test_cleanup_udp_port; echo done > #{mark_path.inspect}' EXIT"
  )

  raise "#{name} selftest unexpectedly passed\n#{output}" if status.success?
  unless output.match?(/\[case-test\] server-stop-timeout group=selftest\.#{name} case=selftest\.last /)
    raise "#{name}: stop timeout in the EXIT trap was not reported\n#{output}"
  end
  unless output.include?("[case-test:selftest.#{name}] selftest.last >>>>>>>> pass:0")
    raise "#{name}: stop timeout did not fail the case that started the server\n#{output}"
  end
  raise "#{name}: EXIT trap stopped at the stop timeout\n#{output}" unless File.exist?(mark_path)
  raise "#{name}: server that ignored SIGTERM still runs\n#{output}" if server_running

  File.read(options_path)
end

# The server that case_test_group_setup starts belongs to no case. The case
# that uses it passes, and the EXIT trap of the runner stops it: a stop
# timeout there fails the shard, which adds no case to its results, also
# when the server leaves a line of the shard log open on SIGTERM.
def server_setup_exit_selftest(root)
  server_setup_exit_check(root, "server_setup_exit", "", "19970")
  server_setup_exit_check(
    root, "server_setup_exit_open_line",
    <<~'SH',
      server_command[2]='trap "printf stopping... >&2" TERM; exec 3> "$1"; echo ready > "$0"
          while :; do sleep 1 3>&- & wait "$!"; done'
    SH
    "19975"
  )

  puts "server_setup_exit_selftest=pass"
end

# Runs the group of server_setup_exit_selftest, with the server command that
# setup sets, and checks the failure of its shard.
def server_setup_exit_check(root, name, setup, port_base)
  output, status, server_running, = server_group_selftest(
    root, name,
    <<~SH,
      #{setup}
      case_test_group_setup()
      {
      #{SELFTEST_START_SERVER.gsub(/^/, "    ")}}
      selftest_uses_server()
      {
          true
      }
      case_test_case "selftest.uses_server" --id native --run selftest_uses_server
    SH
    { "CASE_TEST_PORT_BASE" => port_base }
  )

  raise "#{name} selftest unexpectedly passed\n#{output}" if status.success?
  unless output.include?("[case-test:selftest.#{name}] selftest.uses_server >>>>>>>> pass:1")
    raise "#{name}: the case that used the group's server did not pass\n#{output}"
  end
  unless output.match?(/^\[case-test:selftest\.#{name}\] server-stop-timeout group=\S+ case= /)
    raise "#{name}: stop timeout of the group's server is not a failure of the shard\n#{output}"
  end
  unless output.match?(/\[case-test\] selftest\.#{name} result=fail exit=0 .* run=1 expected=1 ok=1 fail=1 /)
    raise "#{name}: stop timeout in the EXIT trap did not fail the shard\n#{output}"
  end
  raise "#{name}: server that ignored SIGTERM still runs\n#{output}" if server_running
end

# A server that exits by itself on SIGTERM did not time out, also when the
# deadline of its stop expires before the stop cancels it, as when the
# runner does not run in between: the stop waits for the deadline to exit
# before it sends its SIGTERM.
def server_clean_stop_selftest(root)
  output, status, server_running, = server_group_selftest(
    root, "server_clean_stop",
    <<~'SH',
      selftest_clean_stop()
      {
          server_command[2]='trap "exit 0" TERM; exec 3> "$1"; echo ready > "$0"
              while :; do sleep 1 3>&- & wait "$!"; done'
          case_test_start_server "${server_command[@]}"
          read -r _ < "${server_command[3]}"
          kill()
          {
              # deadline_pid: the deadline of case_test_stop_server, which
              # calls this function. Once it exited, ps shows it as a zombie,
              # or not at all once bash has reaped it.
              local state
              local waited=0
              if [[ $# -eq 1 && "$1" == "${deadline_pid:-}" ]]; then
                  state="$(ps -o stat= -p "$1")"
                  while [[ -n "${state}" && "${state}" != *Z* && "${waited}" -lt 100 ]]; do
                      sleep 0.1
                      waited=$((waited + 1))
                      state="$(ps -o stat= -p "$1")"
                  done
              fi
              builtin kill "$@"
          }
          case_test_stop_server
          unset -f kill
      }
      case_test_case "selftest.clean_stop" --id native --run selftest_clean_stop
    SH
    { "CASE_TEST_PORT_BASE" => "19985" }
  )

  raise "a clean stop was reported as a stop timeout\n#{output}" if output.include?("server-stop-timeout")
  unless status.success? && output.include?("[case-test:selftest.server_clean_stop] selftest.clean_stop >>>>>>>> pass:1")
    raise "the case whose server stopped cleanly did not pass\n#{output}"
  end
  raise "the server that exited on SIGTERM still runs\n#{output}" if server_running

  puts "server_clean_stop_selftest=pass"
end

# A process that binds a free UDP port, which no other process can hold
# then, reports it, and reports each SIGTERM, which it survives, and each
# SIGWINCH on stdout.
PORT_BYSTANDER = <<~'RUBY'
  socket = UDPSocket.new
  socket.bind("127.0.0.1", 0)
  trap("TERM") { $stdout.syswrite("TERM\n") }
  trap("WINCH") { $stdout.syswrite("WINCH\n") }
  $stdout.syswrite("#{socket.addr[1]}\n")
  sleep
RUBY

# A program that holds the UDP port of a self-test group gets no signal from
# the self-test. A bystander holds the port. The port cleanup of the case
# runner with the lsof of PATH must signal it: without lsof, nothing does,
# and the self-test is skipped. A self-test group, whose runner stops its
# server and cleans up the port in its EXIT trap, and whose shard the case
# runner cleans up as well, must not.
def port_cleanup_selftest(root)
  reader, writer = IO.pipe
  bystander = Process.spawn(RbConfig.ruby, "-rsocket", "-e", PORT_BYSTANDER, out: writer)
  writer.close
  begin
    port = bystander_line(reader)
    raise "the bystander did not bind a port: #{port.inspect}" unless port.to_s.match?(/\A[1-9][0-9]*\z/)

    run!({}, "bash", "-c", 'source "$1"; case_test_cleanup_udp_port "$2"', "bash",
         File.join(root, "tests/case_test/lib/common.sh"), port)
    if bystander_signals(reader, bystander).empty?
      puts "port_cleanup_selftest=skip (lsof is not installed: the case runner signals no process on its ports)"
      return
    end

    output, status, server_running, = server_group_selftest(
      root, "port_cleanup",
      <<~'SH',
        server_command[2]='exec 3> "$1"; echo ready > "$0"; exec sleep 30'
        selftest_leaves_server()
        {
            case_test_start_server "${server_command[@]}"
            read -r _ < "${server_command[3]}"
        }
        case_test_case "selftest.leaves_server" --id native --run selftest_leaves_server
      SH
      { "CASE_TEST_PORT_BASE" => port }
    )
    raise "port cleanup selftest group failed\n#{output}" unless status.success?
    raise "the server left to the EXIT trap still runs\n#{output}" if server_running

    signals = bystander_signals(reader, bystander)
    raise "the self-test signaled the program on its port: #{signals.inspect}\n#{output}" unless signals.empty?
  ensure
    Process.kill("KILL", bystander)
    Process.wait(bystander)
    reader.close
  end

  puts "port_cleanup_selftest=pass"
end

# Returns the signals that the bystander reported since the last call. The
# kernel delivers pending signals in increasing order, and Ruby runs the
# traps of pending signals in that order: the SIGWINCH sent last comes after
# each SIGTERM sent before it.
def bystander_signals(reader, pid)
  Process.kill("WINCH", pid)
  signals = []
  while (line = bystander_line(reader)) != "WINCH"
    raise "the bystander did not report the SIGWINCH" if line.nil?

    signals << line
  end
  signals
end

def bystander_line(reader)
  return nil unless reader.wait_readable(10)

  line = reader.gets
  line && line.chomp
end

# runner.sh bounds a shard with timeout where the platform has it. Without it,
# as on stock macOS, a shard runs without a time limit, which the selftest
# name cannot check: it is skipped, with a message, instead.
def with_shard_timeout(name)
  if system("bash", "-c", "command -v timeout", out: File::NULL, err: File::NULL)
    yield
  else
    puts "#{name}=skip (timeout is not installed: runner.sh runs a shard without a time limit)"
  end
end

def shard_kill_selftest(root)
  output, status, elapsed, child_running = sigterm_ignoring_child_selftest(
    root, "shard_kill",
    <<~SH,
      # the runner outlives the SIGTERM of the shard timeout
      trap '' TERM
      wait "${child_pid}"
    SH
    {
      "CASE_TEST_SHARD_TIMEOUT" => "3",
      "CASE_TEST_SHARD_KILL_AFTER" => "1",
      "CASE_TEST_PORT_BASE" => "19600"
    }
  )

  raise "shard kill selftest unexpectedly passed\n#{output}" if status.success?
  unless output.match?(/^\[case-test\] selftest\.shard_kill timeout .* killed_after=1s /)
    raise "shard killed after its timeout was not reported\n#{output}"
  end
  raise "runner did not continue after the shard timeout\n#{output}" unless output.include?("[case-test] selftest.after result=pass")
  raise "child that ignored SIGTERM still runs\n#{output}" if child_running
  raise "shard timeout waited for the child to exit by itself\n#{output}" if elapsed >= 20

  puts "shard_kill_selftest=pass"
  puts "elapsed_seconds=#{format("%.3f", elapsed)}"
end

def shard_orphan_selftest(root)
  env = {
    "CASE_TEST_SHARD_TIMEOUT" => "3",
    "CASE_TEST_SHARD_KILL_AFTER" => "10",
    "CASE_TEST_PORT_BASE" => "19940"
  }
  output, status, elapsed, child_running = sigterm_ignoring_child_selftest(
    root, "shard_orphan",
    <<~SH,
      # the SIGTERM of the shard timeout ends the runner before the child
      wait "${child_pid}"
    SH
    env
  )

  raise "shard orphan selftest unexpectedly passed\n#{output}" if status.success?
  unless output.match?(/^\[case-test\] selftest\.shard_orphan timeout .* limit=3s log=/)
    raise "shard whose runner the timeout ended was not reported\n#{output}"
  end
  unless output.include?("[case-test] selftest.after result=pass")
    raise "runner did not continue after the shard timeout\n#{output}"
  end
  raise "child left by the timed-out runner still runs\n#{output}" if child_running
  raise "shard timeout waited for the child to exit by itself\n#{output}" if elapsed >= 20

  shard_runner_kill_check(root, env)

  puts "shard_orphan_selftest=pass"
  puts "elapsed_seconds=#{format("%.3f", elapsed)}"
end

# A runner that SIGKILL ends before the shard timeout leaves its child behind
# as well.
def shard_runner_kill_check(root, env)
  output, status, elapsed, child_running = sigterm_ignoring_child_selftest(
    root, "shard_runner_kill",
    <<~SH,
      kill -KILL "$$"
    SH
    env.merge("CASE_TEST_SHARD_TIMEOUT" => "60")
  )

  raise "shard runner kill selftest unexpectedly passed\n#{output}" if status.success?
  unless output.include?("[case-test] selftest.shard_runner_kill result=fail exit=137 ")
    raise "shard whose runner SIGKILL ended was not reported\n#{output}"
  end
  raise "child left by the killed runner still runs\n#{output}" if child_running
  raise "killed runner waited for the shard timeout\n#{output}" if elapsed >= 20
end

# Links in dir the commands of PATH, the first of each name, but command.
def link_path_commands_but(dir, command)
  ENV.fetch("PATH", "").split(File::PATH_SEPARATOR).select { |path| File.directory?(path) }.each do |path|
    Dir.each_child(path) do |name|
      link = File.join(dir, name)
      File.symlink(File.join(path, name), link) unless name == command || File.symlink?(link)
    end
  end
end

# Without timeout, as on stock macOS, runner.sh runs a shard without a time
# limit, which the shard timeout selftests cannot check: they are skipped,
# with a message, instead of failing once their child has run 30 seconds.
def timeout_missing_selftest(root)
  bin_dir = File.join(root, "build/case_test_arch_check_timeout_missing/bin")
  FileUtils.rm_rf(File.dirname(bin_dir))
  FileUtils.mkdir_p(bin_dir)
  link_path_commands_but(bin_dir, "timeout")

  started_at = Time.now
  output, status = Open3.capture2e(
    { "PATH" => bin_dir },
    RbConfig.ruby, File.join(root, "tests/case_test/lib/architecture_check.rb"), root,
    "--shard-kill-selftest", "--shard-orphan-selftest"
  )
  elapsed = Time.now - started_at

  raise "shard timeout selftests failed without timeout\n#{output}" unless status.success?

  %w[shard_kill_selftest shard_orphan_selftest].each do |name|
    unless output.include?("#{name}=skip (timeout is not installed")
      raise "#{name} was not skipped without timeout\n#{output}"
    end
  end
  raise "shard timeout selftests waited without timeout\n#{output}" if elapsed >= 20

  puts "timeout_missing_selftest=pass"
end

def background_fd_selftest(root)
  work_dir = File.join(root, "build/case_test_arch_check_background_fd")
  FileUtils.rm_rf(work_dir)
  FileUtils.mkdir_p(work_dir)

  manifest_path = File.join(work_dir, "manifest.yml")
  runner_path = File.join(work_dir, "selftest_background_fd.sh")
  File.write(runner_path, <<~SH)
    #!/bin/bash
    set -u
    source #{File.join(root, "tests/case_test/lib/common.sh").inspect}
    case_test_group "selftest.background_fd"
    selftest_run()
    {
        case_test_start_server ruby -e 'trap("TERM") { exit 0 }; sleep 12'
        echo "selftest.background_fd ...>>>>>>>> pass:1"
        case_print_result "selftest.background_fd" "pass"
    }
    case_test_case "selftest.background_fd" --id native --mode self-reporting --run selftest_run
    if case_test_is_discovery; then
        case_test_run
        exit 0
    fi
    case_test_run
    case_test_stop_server
  SH
  FileUtils.chmod("+x", runner_path)

  manifest = {
    "version" => 1,
    "groups" => [
      {
        "id" => "selftest.background_fd",
        "module" => "common",
        "source_paths" => ["README.md"],
        "runner" => "build/case_test_arch_check_background_fd/selftest_background_fd.sh",
        "execution" => "implemented",
        "port_offset" => 0
      }
    ]
  }
  File.write(manifest_path, manifest.to_yaml)

  started_at = Time.now
  output = run!(
    runner_env(root, "CASE_TEST_MANIFEST" => manifest_path, "CASE_TEST_PORT_BASE" => "19400"),
    "bash", File.join(root, "scripts/case_test.sh"),
    "--execute", "--module", "common"
  )
  elapsed = Time.now - started_at

  unless output.include?("[case-test:selftest.background_fd] selftest.background_fd >>>>>>>> pass:1")
    raise "background fd selftest did not report pass\n#{output}"
  end
  raise "background fd selftest waited for background output fd\n#{output}" if elapsed >= 8

  puts "background_fd_selftest=pass"
  puts "elapsed_seconds=#{format("%.3f", elapsed)}"
end

# Stops the case watchdog at each point a TERM can reach it, and checks that
# no process of the watchdog keeps a descriptor of the case shell (descriptor
# 8 here, like the output of a run) once the case shell is done. The sleep of
# the watchdog is a stand-in that catches TERM and keeps running, as a sleep
# that bash before 5.2 has just forked can; it reports the TERM on that
# descriptor. No check waits for time to pass.
def watchdog_selftest(root)
  work_dir = File.join(root, "build/case_test_arch_check_watchdog")
  FileUtils.rm_rf(work_dir)
  FileUtils.mkdir_p(File.join(work_dir, "bin"))
  write_watchdog_selftest_scripts(work_dir)

  # A seam TERMs the watchdog subshell from inside, right after (1) or right
  # before (0) an anchor line of case_test_case_watchdog_start(); "sleeping"
  # uses the TERM of the stop.
  self_term = %q(kill -TERM "$(exec sh -c 'echo "${PPID}"')")
  started = File.join(work_dir, "started").inspect
  points = {
    "sleeping" => nil,
    "unarmed" => [1, "(", self_term],
    "forked" => [1, 'sleep "${timeout_s}" &', "read -r _ < #{started}; #{self_term}"],
    "prefork" => [0, 'sleep "${timeout_s}" &', self_term]
  }
  source = File.read(File.join(root, "tests/case_test/lib/common.sh")).lines
  failures = []
  points.each do |point, seam|
    # A stop that relies on TERM can hang at "prefork" instead of failing
    # (bash before 5.2), so that point runs once the others passed.
    break if point == "prefork" && !failures.empty?

    failure = run_watchdog_selftest_point(work_dir, point, watchdog_seamed_script(source, seam))
    failures << failure if failure
  end
  raise "watchdog selftest failed\n#{failures.join("\n")}" unless failures.empty?

  puts "watchdog_selftest=pass"
  puts "watchdog_points=#{points.keys.join(",")}"
  puts "watchdog_bash=#{run!({}, "bash", "-c", "echo \"${BASH_VERSION}\"").chomp}"
end

def write_watchdog_selftest_scripts(work_dir)
  started_path = File.join(work_dir, "started")
  File.write(File.join(work_dir, "bin/sleep"), <<~SH)
    #!/bin/sh
    exec ruby -e '
      trap("TERM") { IO.for_fd(8, autoclose: false).syswrite("survived-term\\n") }
      File.write(#{File.join(work_dir, "sleep.pid").inspect}, Process.pid.to_s)
      File.open(#{started_path.inspect}, "w") { |fifo| fifo.puts(Process.pid) }
      loop { sleep }'
  SH
  FileUtils.chmod("+x", File.join(work_dir, "bin/sleep"))

  File.write(File.join(work_dir, "driver.sh"), <<~SH)
    #!/bin/bash
    set -u
    source #{File.join(work_dir, "common.sh").inspect}
    case_test_case_watchdog_start selftest.watchdog native 1000 > #{File.join(work_dir, "watchdog.log").inspect} 2>&1
    if [[ "$1" = "sleeping" ]]; then
        read -r _ < #{started_path.inspect}
        case_test_case_watchdog_stop
    else
        wait "${CASE_TEST_CASE_WATCHDOG_PID}"
    fi
  SH
end

# Returns common.sh with the seam line inserted next to its anchor line in
# case_test_case_watchdog_start(), or nil when that anchor is missing.
def watchdog_seamed_script(source, seam)
  return source.join unless seam

  offset, anchor, line = seam
  start = source.index { |text| text.start_with?("case_test_case_watchdog_start()") }
  at = start && (start...source.length).find { |i| source[i].strip == anchor }
  at && source.dup.insert(at + offset, "#{line}\n").join
end

# Runs one point; returns its failure, or nil when it passed.
def run_watchdog_selftest_point(work_dir, point, script)
  return "#{point}: no anchor line for its seam in case_test_case_watchdog_start()" unless script

  File.write(File.join(work_dir, "common.sh"), script)
  started_path = File.join(work_dir, "started")
  FileUtils.rm_f([started_path, File.join(work_dir, "sleep.pid")])
  File.mkfifo(started_path)

  reader, writer = IO.pipe
  pid = Process.spawn(
    { "PATH" => "#{File.join(work_dir, "bin")}:#{ENV.fetch("PATH")}" },
    "bash", File.join(work_dir, "driver.sh"), point,
    8 => writer,
    out: File.join(work_dir, "#{point}.out"),
    err: [:child, :out]
  )
  writer.close
  done_reader, done_writer = IO.pipe
  waiter = Thread.new do
    Process.wait(pid)
    done_writer.close
  end

  # Ready on a TERM report, on end of file (no process holds descriptor 8
  # any more), or when the case shell exits.
  IO.select([reader, done_reader])
  report = reader.read_nonblock(64, exception: false)
  kill_watchdog_stand_in(work_dir) if report
  waiter.join
  reader.close
  done_reader.close
  return nil if report.nil?
  return "#{point}: a process of the watchdog outlived the case shell" if report == :wait_readable

  "#{point}: the sleep survived a TERM"
end

def kill_watchdog_stand_in(work_dir)
  pid_path = File.join(work_dir, "sleep.pid")
  return unless File.exist?(pid_path)

  Process.kill("KILL", File.read(pid_path).to_i)
rescue Errno::ESRCH
  nil
end

def wait_for_log_selftest(root)
  work_dir = File.join(root, "build/case_test_arch_check_wait_for_log")
  FileUtils.rm_rf(work_dir)
  FileUtils.mkdir_p(work_dir)

  log_path = File.join(work_dir, "marker.log")
  script_path = File.join(work_dir, "selftest_wait_for_log.sh")
  File.write(script_path, <<~SH)
    #!/bin/bash
    set -u
    source #{File.join(root, "tests/case_test/lib/common.sh").inspect}
    : > #{log_path.inspect}
    (sleep 0.2; echo "delayed-marker" >> #{log_path.inspect}) &
    writer_pid="$!"
    case_test_wait_for_log #{log_path.inspect} "delayed-marker" 20 0.05
    wait "${writer_pid}"
    if case_test_wait_for_log #{log_path.inspect} "missing-marker" 2 0.05; then
        exit 1
    fi
  SH
  FileUtils.chmod("+x", script_path)

  run!({}, "bash", script_path)
  puts "wait_for_log_selftest=pass"
end

def binary_log_selftest(root)
  work_dir = File.join(root, "build/case_test_arch_check_binary_log")
  FileUtils.mkdir_p(work_dir)
  common = File.join(root, "tests/case_test/lib/common.sh")
  cases = [
    ["http3/core.sh", "case_http3_core_h3_ping",
     "", "", "====>ping_id:1\n====>no ping_id\n"],
    ["transport/stream.sh", "case_transport_stream_send_header_after_reset_stream",
     "xqc_conn_destroy|err:0x0|\n" \
     "xqc_destroy_stream|err:0x10c|send_state:3|recv_state:5|stream_id:0|\n",
     "", ""],
    ["transport/multipath.sh", "case_transport_multipath_NAT_rebinding_path_1",
     "", "|path:1|REBINDING|validate NAT rebinding addr|\n", ""]
  ]
  checks = 0

  cases.each do |runner, function, client_log, server_log, stdout|
    source = File.read(File.join(root, "tests/case_test", runner))
    body = source[/^#{Regexp.escape(function)}\(\)\n\{.*?^\}/m]
    raise "missing case function #{function}" unless body

    scenarios = %w[text binary missing]
    if stdout.empty?
      scenarios += %w[client_error server_error allowed_error]
    end
    scenarios.each do |scenario|
      fixture = File.join(work_dir, "#{function}-#{scenario}")
      FileUtils.mkdir_p(fixture)
      prefix = scenario == "text" ? "ordinary record\n" : "binary\x00payload\n"
      logs = {"clog" => prefix + client_log, "slog" => prefix + server_log,
              "stdout" => stdout}
      if scenario == "missing"
        logs = {"clog" => prefix, "slog" => prefix, "stdout" => ""}
      elsif scenario == "client_error"
        logs["clog"] += "[error] unexpected\x00client failure\n"
      elsif scenario == "server_error"
        logs["slog"] += "[error] unexpected\x00server failure\n"
      elsif scenario == "allowed_error"
        allowed = if runner.include?("stream")
          "stream"
        else
          "no match path challenge data"
        end
        logs["clog"] += "[error] #{allowed}\x00details\n"
      end
      logs.each do |name, contents|
        File.binwrite(File.join(fixture, "fixture-#{name}"), contents)
      end

      script = <<~SH
        set -u
        source #{common.inspect}
        cd #{fixture.inspect}
        #{body}
        clear_log() { cp fixture-clog clog; cp fixture-slog slog; }
        case_test_stop_server() { :; }
        case_test_start_server() { :; }
        case_test_sudo() { "$@"; }
        sleep() { :; }
        selftest_client() { cat fixture-stdout; }
        CLIENT_BIN=selftest_client
        SERVER_BIN=unused
        clear_log
        #{function}
      SH
      output = run!({"LC_ALL" => "C"}, "bash", "-c", script)
      pass = %w[text binary allowed_error].include?(scenario)
      expected = ">>>>>>>> pass:#{pass ? 1 : 0}"
      unless output.include?(expected) && !output.match?(/binary file.*matches/i)
        raise "binary log assertion failed: #{function}/#{scenario}\n#{output}"
      end
      checks += 1
    end
  end
  puts "binary_log_selftest=pass"
  puts "binary_log_assertions=#{checks}"
end

def parallel_budget_selftest(root)
  work_dir = File.join(root, "build/case_test_arch_check_budget")
  FileUtils.rm_rf(work_dir)
  FileUtils.mkdir_p(work_dir)

  trace_path = File.join(work_dir, "trace.log")
  manifest_path = File.join(work_dir, "manifest.yml")
  groups = %w[
    selftest.alpha
    selftest.beta
    selftest.gamma
    selftest.delta
    selftest.epsilon
  ]

  groups.each do |group_id|
    runner_path = File.join(work_dir, "#{group_id.tr(".", "_")}.sh")
    write_selftest_runner(runner_path, root, group_id, trace_path)
  end

  manifest = {
    "version" => 1,
    "max_parallel_jobs" => 2,
    "groups" => groups.map.with_index do |group_id, index|
      {
        "id" => group_id,
        "module" => "common",
        "source_paths" => ["README.md"],
        "runner" => "build/case_test_arch_check_budget/#{group_id.tr(".", "_")}.sh",
        "execution" => "implemented",
        "port_offset" => index
      }
    end
  }
  File.write(manifest_path, manifest.to_yaml)

  output = run!(
    runner_env(root, "CASE_TEST_MANIFEST" => manifest_path, "CASE_TEST_PORT_BASE" => "19200"),
    "bash", File.join(root, "scripts/case_test.sh"),
    "--execute", "--parallel", "--jobs", "auto", "--module", "common"
  )

  trace = File.read(trace_path).lines.map { |line| line.chomp.split("\t") }
  active = 0
  max_active = 0
  saw_overlap = false
  trace.each do |fields|
    case fields[0]
    when "start"
      active += 1
      max_active = [max_active, active].max
      saw_overlap = true if active > 1
    when "end"
      active -= 1
    end
  end

  raise "parallel budget exceeded: max_active=#{max_active}\n#{trace.inspect}\n#{output}" if max_active > 2
  raise "parallel budget did not allow overlap\n#{trace.inspect}\n#{output}" unless saw_overlap
  raise "auto budget was not reported\n#{output}" unless output.include?("scheduling groups with jobs=2")

  puts "parallel_budget_selftest=pass"
  puts "max_active=#{max_active}"
end

if modes.include?("--all") || modes.include?("--ownership")
  ownership(root)
end

if modes.include?("--all") || modes.include?("--runner-syntax")
  runner_syntax(root)
end

if modes.include?("--all") || modes.include?("--case-exit-selftest")
  case_exit_selftest(root)
end

if modes.include?("--all") || modes.include?("--parallel-selftest")
  parallel_selftest(root)
end

if modes.include?("--all") || modes.include?("--run-dir-selftest")
  run_dir_selftest(root)
end

if modes.include?("--all") || modes.include?("--case-filter-run-dir-selftest")
  case_filter_run_dir_selftest(root)
end

if modes.include?("--all") || modes.include?("--case-filter-missing-selftest")
  case_filter_missing_selftest(root)
end

if modes.include?("--all") || modes.include?("--case-filter-id-selftest")
  case_filter_id_selftest(root)
end

if modes.include?("--all") || modes.include?("--event-dedupe-selftest")
  event_dedupe_selftest(root)
end

if modes.include?("--all") || modes.include?("--coverage-mismatch-selftest")
  coverage_mismatch_selftest(root)
end

if modes.include?("--all") || modes.include?("--build-gate-selftest")
  build_gate_selftest(root)
end

if modes.include?("--all") || modes.include?("--parallel-budget-selftest")
  parallel_budget_selftest(root)
end

if modes.include?("--all") || modes.include?("--parallel-failure-selftest")
  parallel_failure_selftest(root)
end

if modes.include?("--all") || modes.include?("--case-timeout-selftest")
  case_timeout_selftest(root)
end

if modes.include?("--all") || modes.include?("--server-stop-selftest")
  server_stop_selftest(root)
end

if modes.include?("--all") || modes.include?("--server-owner-selftest")
  server_owner_selftest(root)
end

if modes.include?("--all") || modes.include?("--server-stop-exit-selftest")
  server_stop_exit_selftest(root)
end

if modes.include?("--all") || modes.include?("--server-setup-exit-selftest")
  server_setup_exit_selftest(root)
end

if modes.include?("--all") || modes.include?("--server-clean-stop-selftest")
  server_clean_stop_selftest(root)
end

if modes.include?("--all") || modes.include?("--port-cleanup-selftest")
  port_cleanup_selftest(root)
end

if modes.include?("--all") || modes.include?("--shard-kill-selftest")
  with_shard_timeout("shard_kill_selftest") { shard_kill_selftest(root) }
end

if modes.include?("--all") || modes.include?("--shard-orphan-selftest")
  with_shard_timeout("shard_orphan_selftest") { shard_orphan_selftest(root) }
end

if modes.include?("--all") || modes.include?("--timeout-missing-selftest")
  timeout_missing_selftest(root)
end

if modes.include?("--all") || modes.include?("--background-fd-selftest")
  background_fd_selftest(root)
end

if modes.include?("--all") || modes.include?("--watchdog-selftest")
  watchdog_selftest(root)
end

if modes.include?("--all") || modes.include?("--wait-for-log-selftest")
  wait_for_log_selftest(root)
end

if modes.include?("--all") || modes.include?("--binary-log-selftest")
  binary_log_selftest(root)
end
