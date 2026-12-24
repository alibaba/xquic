#!/usr/bin/env ruby
# frozen_string_literal: true

require "fileutils"
require "open3"
require "yaml"

root = ARGV.shift || abort("usage: architecture_check.rb <repo-root> [--ownership|--runner-syntax|--runner-locals-selftest|--parallel-selftest|--run-dir-selftest|--case-filter-run-dir-selftest|--case-filter-missing-selftest|--case-filter-id-selftest|--event-dedupe-selftest|--coverage-mismatch-selftest|--build-gate-selftest|--parallel-budget-selftest|--parallel-failure-selftest|--case-timeout-selftest|--background-fd-selftest|--watchdog-selftest|--wait-for-log-selftest|--binary-log-selftest|--all]")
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

# Bash scoping is dynamic. case_test_run runs each case function, directly or
# through case_test_run_self_reporting_case, so a case function, or a helper
# that it calls, that assigns a local variable of these two functions without
# declaring it local changes the runner's variable: a case that set
# `selected`, the case filter, made the runner skip every later case of its
# group and still exit 0.
RUNNER_FUNCTIONS = %w[case_test_run case_test_run_self_reporting_case].freeze
SHELL_NAME = /[A-Za-z_][A-Za-z0-9_]*/
STATEMENT_START = /(?:\A|[;&|(){}!`]|\b(?:then|do|else|elif|if|while|until))\s*/

# Reads shell code line by line, replaces its quoted text by underscores and
# drops its comments and here-documents, so that only shell code is matched.
# A quoted string may span lines; an escape or a ${...} expansion ends with
# its line.
class ShellCodeScanner
  # a here-document operator, not a here-string nor a shift
  HEREDOC = /(?<!<)<<(?!<)-?\s*\\?['"]?(#{SHELL_NAME})/
  ARITHMETIC_EXPRESSION = /\(\(.*?\)\)/

  def initialize
    @quote = nil
    @heredoc = nil
  end

  def lines(text)
    text.each_line.map { |line| scan_line(line) }
  end

  private

  def scan_line(line)
    return heredoc_line(line) if @heredoc

    raw = line.chomp
    code = code_of(raw)
    @heredoc = heredoc_delimiter(raw, code)
    code
  end

  # The code keeps each character of the line in place, with its quoted text
  # replaced: read a quoted delimiter, such as 'EOF', from the line itself.
  def heredoc_delimiter(raw, code)
    outside_arithmetic = code.gsub(ARITHMETIC_EXPRESSION) { |expression| " " * expression.length }
    operator = HEREDOC.match(outside_arithmetic)
    raw[operator.begin(1), operator[1].length] if operator
  end

  def heredoc_line(line)
    @heredoc = nil if line.strip == @heredoc
    ""
  end

  def code_of(line)
    @code = +""
    @escaped = false
    @expansion = nil
    line.each_char.with_index do |char, index|
      break unless scan_char(char, line[index + 1])
    end
    @code
  end

  # Appends char to the code; false at a comment, which ends the line.
  def scan_char(char, following)
    if @escaped
      escaped_char(char)
    elsif @expansion
      expansion_char(char)
    elsif char == "\\" && @quote != "'"
      escape(char)
    elsif @quote
      quoted_char(char, following)
    else
      return unquoted_char(char)
    end
    true
  end

  def escape(char)
    @code << (@quote ? "_" : char)
    @escaped = true
  end

  def escaped_char(char)
    @code << (@quote ? "_" : char)
    @escaped = false
  end

  # a ${...} expansion in double quotes may assign: ${name:=value}
  def expansion_char(char)
    @code << char
    @expansion += 1 if char == "{"
    @expansion -= 1 if char == "}"
    @expansion = nil if @expansion.zero?
  end

  def quoted_char(char, following)
    if @quote == "\"" && char == "$" && following == "{"
      @code << char
      @expansion = 0
    elsif char == @quote
      @code << char
      @quote = nil
    else
      @code << "_"
    end
  end

  def unquoted_char(char)
    if %w[' "].include?(char)
      @quote = char
    elsif comment?(char)
      return false
    end
    @code << char
    true
  end

  def comment?(char)
    char == "#" && (@code.empty? || @code[-1].match?(/[\s;&|(]/))
  end
end

# The script with its quoted text replaced by underscores and its comments
# and here-documents removed, line for line, so that only shell code is
# matched.
def shell_code_lines(text)
  ShellCodeScanner.new.lines(text)
end

DECLARATION = /#{STATEMENT_START}(local|declare|typeset|export|readonly|unset)((?:\s+-[A-Za-z]+)*)\s+([^;&|)]*)/
DECLARATION_COMMANDS = %w[local declare typeset export readonly].freeze
ASSIGNMENT = /#{STATEMENT_START}(#{SHELL_NAME})(?:\[[^\]]*\])?\+?=/
LOOP_VARIABLE = /\bfor\s+(#{SHELL_NAME})\b/
OPTION_VARIABLE = /\b(?:printf\s+-v|getopts\s+\S+)\s+(#{SHELL_NAME})\b/
READ_COMMAND = /#{STATEMENT_START}(read|mapfile|readarray)\b((?:\s+[^\s;&|<>)]+)*)/
# the options of each command that take the next word as their value; the
# value of read -a is the array that it assigns
READ_VALUE_OPTIONS = {
  "read" => /\A-[^a]*[dinNptu]\z/,
  "mapfile" => /\A-\w*[dnOsuCc]\z/,
  "readarray" => /\A-\w*[dnOsuCc]\z/
}.freeze
ARITHMETIC = /\(\((.*?)\)\)|\blet\s+([^;&|]*)/
ARITHMETIC_ASSIGNMENT = /
  (#{SHELL_NAME})\s*(?:[-+*\/%&|^]|<<|>>)?=(?!=) |
  (?:\+\+|--)\s*(#{SHELL_NAME}) |
  (#{SHELL_NAME})\s*(?:\+\+|--)
/x
DEFAULT_ASSIGNMENT = /\$\{(#{SHELL_NAME}):?=/

# The names that one line of shell code assigns, with whether a local,
# declare or typeset statement declares them local.
def shell_assigned_names(code)
  assigned = [
    code.scan(ASSIGNMENT).flatten - DECLARATION_COMMANDS,
    code.scan(LOOP_VARIABLE).flatten,
    code.scan(OPTION_VARIABLE).flatten,
    read_names(code),
    arithmetic_names(code),
    code.scan(DEFAULT_ASSIGNMENT).flatten
  ]
  declared_names(code) + assigned.flatten.map { |name| [name, false] }
end

def declared_names(code)
  code.scan(DECLARATION).flat_map do |command, flags, words|
    # declare -f, -F and -p name functions or print variables
    next [] if flags.match?(/[fFp]/)

    local = %w[local declare typeset].include?(command) && !flags.include?("g")
    words.split.map do |word|
      name = word[/\A(#{SHELL_NAME})(?:\[|\+?=|\z)/, 1]
      [name, local] if name
    end.compact
  end
end

def read_names(code)
  code.scan(READ_COMMAND).flat_map do |command, words|
    read_operands(READ_VALUE_OPTIONS.fetch(command), words.split)
  end
end

def read_operands(value_option, words)
  names = []
  skip = false
  words.each do |word|
    if skip
      skip = false
    elsif word.match?(value_option)
      skip = true
    elsif word.match?(/\A#{SHELL_NAME}\z/)
      names << word
    end
  end
  names
end

def arithmetic_names(code)
  code.scan(ARITHMETIC).flat_map do |arith, let|
    (arith || let).scan(ARITHMETIC_ASSIGNMENT).flat_map(&:compact)
  end
end

def runner_locals(root)
  source = File.read(File.join(root, "tests/case_test/lib/common.sh"))
  RUNNER_FUNCTIONS.flat_map do |function|
    body = source[/^#{Regexp.escape(function)}\(\)\n\{.*?^\}/m]
    raise "missing runner function #{function}" unless body

    shell_code_lines(body).flat_map do |code|
      shell_assigned_names(code).select { |_name, local| local }.map(&:first)
    end
  end.uniq
end

# Walks the functions of a script line by line, and records the line,
# function and name of each assignment to one of the runner's local
# variables that the function did not declare local before.
class RunnerLocalAssignments
  FUNCTION = /\A\s*(?:function\s+)?(#{SHELL_NAME})\s*\(\s*\)/

  def initialize(runner_names, skip)
    @runner_names = runner_names
    @skip = skip
    @violations = []
    @function = nil
    @depth = 0
    @locals = []
    @continued = false
  end

  def scan(lines)
    lines.each_with_index { |code, index| visit(code, index + 1) }
    @violations
  end

  private

  def visit(code, line)
    enter_function(code)
    statement = @continued ? code.sub(/\A\s*\S*/, "") : code
    @continued = code.end_with?("\\")
    check(statement, line) if checked?(code)
    @depth += code.count("{") - code.count("}")
    @function = nil if @function && @depth.zero? && code.include?("}")
  end

  def enter_function(code)
    return unless @depth.zero? && code =~ FUNCTION

    @function = Regexp.last_match(1)
    @locals = []
  end

  def checked?(code)
    in_body = @depth.positive? || code.include?("{")
    @function && in_body && !@skip.include?(@function)
  end

  def check(statement, line)
    shell_assigned_names(statement).each do |name, local|
      if local
        @locals << name
      elsif @runner_names.include?(name) && !@locals.include?(name)
        @violations << [line, @function, name]
      end
    end
  end
end

# The line, function and name of each assignment of a script's functions to
# one of the runner's local variables that the function did not declare
# local before.
def runner_local_assignments(path, runner_names, skip = [])
  RunnerLocalAssignments.new(runner_names, skip)
                        .scan(shell_code_lines(File.read(path)))
end

def runner_local_messages(path, display_path, runner_names, skip = [])
  runner_local_assignments(path, runner_names, skip).map do |line, function, name|
    "#{display_path}:#{line}:#{function}() assigns #{name}, a local variable " \
      "of the case runner, without declaring it local"
  end
end

def runner_syntax(root)
  manifest = YAML.load_file(File.join(root, "tests/case_test/manifest.yml"))
  owners = Hash.new { |hash, key| hash[key] = [] }
  runner_names = runner_locals(root)
  helper_violations = runner_local_messages(
    File.join(root, "tests/case_test/lib/common.sh"), "tests/case_test/lib/common.sh",
    runner_names, RUNNER_FUNCTIONS
  )
  unless helper_violations.empty?
    raise "case helpers change the runner's variables:\n#{helper_violations.join("\n")}"
  end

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

    violations.concat(runner_local_messages(runner, group.fetch("runner"),
                                            runner_names))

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

def runner_locals_selftest(root)
  work_dir = File.join(root, "build/case_test_arch_check_runner_locals")
  FileUtils.rm_rf(work_dir)
  FileUtils.mkdir_p(work_dir)

  runner_names = runner_locals(root)
  %w[selected status name id].each do |name|
    raise "runner local #{name} was not found: #{runner_names.inspect}" unless runner_names.include?(name)
  end

  script_path = File.join(work_dir, "runner_locals.sh")
  File.write(script_path, <<~'SH')
    sets_filter()
    {
        selected=`grep -a "version selected" slog`
    }

    declares_first()
    {
        local status=0
        local id="$1" name="$2"
        run_client || status=1
        name="${name}-retry"
        [[ "${status}" -eq 0 ]]
    }

    declares_late()
    {
        status=1
        local status
    }

    quotes_and_comments()
    {
        # status=1 in a comment
        grep -q 'status=403' stdlog
        echo "selected=none" \
            mode=not-a-statement
    }

    loops_and_reads()
    {
        for name in a b; do :; done
        while read -r id rest; do :; done < ids
        printf -v mode '%s' x
        ((index++))
        : "${run_func:=missing}"
        export matched=1
    }

    quoted_heredoc()
    {
        openssl req -config /dev/stdin <<'EOF'
    status=1 in a here-document
    EOF
        (( id = 1 << bits ))
        status=1
    }

    here_string()
    {
        read -r name <<< "$1"
        mode=1
    }

    arrays()
    {
        mapfile -t matched < list
        readarray -C callback -c 1 index < list
        read -r -t 5 -a id
    }

    continued()
    {
        run_client -x 1 \
            > stdlog 2>&1 || status=1
    }
  SH

  expected = [
    "sets_filter:selected", "declares_late:status", "loops_and_reads:name",
    "loops_and_reads:id", "loops_and_reads:mode", "loops_and_reads:index",
    "loops_and_reads:run_func", "loops_and_reads:matched",
    "quoted_heredoc:id", "quoted_heredoc:status", "here_string:name",
    "here_string:mode", "arrays:matched", "arrays:index", "arrays:id",
    "continued:status"
  ]
  actual = runner_local_assignments(script_path, runner_names).map do |_line, function, name|
    "#{function}:#{name}"
  end
  unless actual.sort == expected.sort
    raise "runner local assignments: expected #{expected.sort.inspect}, got #{actual.sort.inspect}"
  end

  puts "runner_locals_selftest=pass"
  puts "runner_locals=#{runner_names.join(",")}"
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
    {
      "CASE_TEST_MANIFEST" => manifest_path,
      "CASE_TEST_PORT_BASE" => "19000"
    },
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
      {
        "CASE_TEST_MANIFEST" => manifest_path,
        "CASE_TEST_PORT_BASE" => "19500"
      },
      "bash", File.join(root, "scripts/case_test.sh"),
      "--execute", "--module", "common",
      out: outputs[0],
      err: [:child, :out]
    ),
    Process.spawn(
      {
        "CASE_TEST_MANIFEST" => manifest_path,
        "CASE_TEST_PORT_BASE" => "19600"
      },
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
    {
      "CASE_TEST_MANIFEST" => manifest_path,
      "CASE_TEST_PORT_BASE" => "19700"
    },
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
    {
      "CASE_TEST_MANIFEST" => manifest_path,
      "CASE_TEST_PORT_BASE" => "19900"
    },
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
  env = {
    "CASE_TEST_MANIFEST" => manifest_path,
    "CASE_TEST_PORT_BASE" => "19960"
  }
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
    {
      "CASE_TEST_MANIFEST" => manifest_path,
      "CASE_TEST_PORT_BASE" => "19800"
    },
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
    {
      "CASE_TEST_MANIFEST" => manifest_path,
      "CASE_TEST_PORT_BASE" => "19920"
    },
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
    {
      "CASE_TEST_MANIFEST" => manifest_path,
      "CASE_TEST_PORT_BASE" => "19100"
    },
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
    {
      "CASE_TEST_MANIFEST" => manifest_path,
      "CASE_TEST_CASE_TIMEOUT" => "1",
      "CASE_TEST_SHARD_TIMEOUT" => "20",
      "CASE_TEST_PORT_BASE" => "19300"
    },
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
    {
      "CASE_TEST_MANIFEST" => manifest_path,
      "CASE_TEST_PORT_BASE" => "19400"
    },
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
    {
      "CASE_TEST_MANIFEST" => manifest_path,
      "CASE_TEST_PORT_BASE" => "19200"
    },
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

if modes.include?("--all") || modes.include?("--runner-locals-selftest")
  runner_locals_selftest(root)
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
