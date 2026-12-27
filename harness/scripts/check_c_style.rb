# frozen_string_literal: true

require "open3"
require "rexml/document"
require_relative "c_record_layout"
require_relative "c_unit_registrations"

FormattingEdit = Struct.new(:offset, :length, :text, :first_line, :last_line)

def git(*args)
  output, error, status = Open3.capture3("git", "--literal-pathspecs", *args, binmode: true)
  abort error unless status.success?
  output
end

def changed_paths(base)
  fields = git("diff", "--name-status", "--find-renames", "--ignore-submodules=none", "-z", base, "--")
           .force_encoding("UTF-8").split("\0")
  changes = []
  while (status = fields.shift)
    path = fields.shift
    changes << (status.start_with?("R") ? [fields.shift, path] : [path, nil])
  end
  changes
end

def changed_lines(base, path, previous)
  diff = git("diff", "--no-ext-diff", "--no-textconv", "--no-color", "--find-renames", "--text",
             "--unified=0", "--inter-hunk-context=0", "--diff-algorithm=myers",
             base, "--", *[previous, path].compact)
  diff.scan(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/).each_with_object([]) do |(start, size), ranges|
    length = size ? Integer(size) : 1
    ranges << (Integer(start)..(Integer(start) + length - 1)) if length.positive?
  end
end

def spliced_comment_source(lines)
  # C removes backslash-newline before tokenizing comments and literals.
  starts = []
  source = String.new(encoding: Encoding::BINARY)
  lines.each do |line|
    starts << source.bytesize
    source << line.b.sub(/\\\r?\n\z/, "")
  end
  [source, starts]
end

def report_comments(path, lines, changed, errors)
  source, starts = spliced_comment_source(lines)
  tokens = %r{^[ \t]*\#[ \t]*(?:include(?:_next)?|import)[ \t]*<[^>\n]*> |
             (#{CSource::BLOCK_COMMENT}) | #{CSource::STRING} | #{CSource::CHARACTER} | (#{CSource::LINE_COMMENT})}x
  source.scan(tokens) do |block, line_comment|
    comment = block || line_comment
    next unless comment

    offset = Regexp.last_match.begin(0)
    first = CSource.line_number(starts, offset)
    last = CSource.line_number(starts, offset + comment.bytesize - 1)
    if line_comment
      report_line_comment(path, first..last, changed, errors)
    elsif block.include?("\n") && block.end_with?("*/")
      report_block_comment(path, lines, first..last, changed, errors)
    end
  end
end

def report_line_comment(path, range, changed, errors)
  line = range.find { |number| changed[number] }
  errors << "#{path}:#{line}:1: use a block comment instead of a C line comment" if line
end

def report_block_comment(path, lines, range, changed, errors)
  comment_lines = lines[(range.begin - 1)..(range.end - 1)]
  return if comment_lines.any? { |line| /\\\r?\n\z/.match(line) }

  indent = Regexp.escape(comment_lines.first[/\A[ \t]*/])
  boundary = {
    range.begin => /\A#{indent}\/\*[*!]?\z/,
    range.end => /\A#{indent} \*\/\z/
  }
  body = /\A#{indent} \*(?: .*|)\z/
  range.each do |number|
    next unless changed[number]

    pattern = boundary.fetch(number, body)
    unless pattern.match(lines[number - 1].chomp)
      errors << "#{path}:#{number}:1: use the XQUIC multiline block comment layout"
    end
  end
end

def formatter_args(formatter, path, scope)
  args = [formatter, "--style=file:#{File.expand_path('.clang-format')}", "--assume-filename=#{path}",
          "--output-replacements-xml"]
  scope.sort.slice_when { |before, after| after != before + 1 }.each do |group|
    args << "--lines=#{group.first}:#{group.last}"
  end
  args
end

def formatting_edits(result, starts)
  result.elements.to_a("replacement").map do |replacement|
    offset = Integer(replacement.attributes["offset"])
    length = Integer(replacement.attributes["length"])
    first = CSource.line_number(starts, offset)
    last = CSource.line_number(starts, offset + [length - 1, 0].max)
    FormattingEdit.new(offset, length, replacement.text.to_s, first, last)
  end
end

def affected_formatting_lines(edits, scope)
  selected = scope.each_with_object({}) { |line, lookup| lookup[line] = true }
  edits.map do |edit|
    (edit.first_line..edit.last_line).find { |line| selected[line] }
  end.compact.uniq
end

def report_formatting(formatter, path, source, starts, changed, groups, errors)
  scope = changed.keys | groups.flatten
  output, stderr, status = Open3.capture3(*formatter_args(formatter, path, scope), stdin_data: source, binmode: true)
  unless status.success?
    errors << "#{path}: clang-format failed (#{status.exitstatus}): #{stderr.strip}"
    return
  end

  result = REXML::Document.new(output).root
  raise ArgumentError, "#{path}: invalid clang-format output" unless result && result.name == "replacements"
  if result.attributes["incomplete_format"] == "true"
    errors << "#{path}: clang-format could not format the selected lines"
    return
  end

  edits = formatting_edits(result, starts)
  remaining = edits - CRecordLayout.preserved_padding(groups, edits, source, starts)
  affected_formatting_lines(remaining, scope).each do |line|
    errors << "#{path}:#{line}:1: format this change with clang-format"
  end
rescue Errno::ENOENT
  errors << "#{path}: clang-format not found (#{formatter}); install it or set CLANG_FORMAT"
end

def check_changed_lines(path, lines, ranges, errors)
  ranges.each_with_object({}) do |range, changed|
    range.each do |number|
      changed[number] = true
      line = lines.fetch(number - 1).chomp
      errors << "#{path}:#{number}:81: line exceeds 80 columns" if line.length > 80
      errors << "#{path}:#{number}:1: use spaces instead of tabs" if line.include?("\t")
      errors << "#{path}:#{number}:1: remove trailing whitespace" if /[ \t]\z/.match(line)
    end
  end
end

def check_formatter_version(formatter)
  output, status = Open3.capture2e(formatter, "--version", binmode: true)
  return if status.success? && /\bclang-format version 18(?:[.\s]|\z)/.match(output)

  abort "clang-format 18 is required (#{formatter} reported: #{output.lines.first.to_s.strip})"
rescue Errno::ENOENT
  abort "clang-format not found (#{formatter}); install clang-format 18 or set CLANG_FORMAT"
end

def check_source(path, ranges, formatter, errors)
  source = File.read(path, encoding: "UTF-8")
  raise ArgumentError, "#{path}: C source must be UTF-8" unless source.valid_encoding?

  lines = source.lines
  changed = check_changed_lines(path, lines, ranges, errors)
  report_comments(path, lines, changed, errors)
  starts = CSource.line_starts(lines)
  groups = CRecordLayout.touched_groups(path, source, starts, changed, errors)
  report_formatting(formatter, path, source, starts, changed, groups, errors)
end

def previous_cunit_registrations(base, path)
  return [] if git("ls-tree", base, "--", path).empty?

  previous = git("show", "#{base}:#{path}").force_encoding("UTF-8")
  CUnitRegistrations.read(previous).map { |entry| [entry.label, entry.callback] }
end

def report_unknown_cunit_registrations(base, path, registrations, errors)
  unknown = registrations.select { |entry| entry.callback.nil? }
  return if unknown.empty?

  touched = changed_lines(base, path, nil)
  unknown.each do |entry|
    next unless touched.any? { |range| range.begin <= entry.last_line && range.end >= entry.line }

    errors << "#{path}:#{entry.line}:1: cannot check CUnit naming for this registration expression"
  end
end

def cunit_definitions
  unit_sources = git("ls-files", "-z", "--", "tests/unittest/").force_encoding("UTF-8").split("\0")
  unit_sources.flat_map do |file|
    next [] unless file.end_with?(".c") && File.file?(file) && !File.symlink?(file)

    CUnitRegistrations.definitions(File.read(file, encoding: "UTF-8"))
  end
end

def report_cunit_definitions(path, added, errors)
  definitions = cunit_definitions
  added.each do |entry|
    location = "#{path}:#{entry.line}:1"
    if !CUnitRegistrations::NAME.match(entry.callback)
      errors << "#{location}: #{entry.callback} must use xqc_test_<module>_<scenario>"
    elsif !definitions.include?(entry.callback)
      errors << "#{location}: define void #{entry.callback}(void) in a CUnit source file"
    end
  end
end

def check_cunit_registrations(base, errors)
  path = CUnitRegistrations::PATH
  return unless File.file?(path)

  existing = previous_cunit_registrations(base, path)
  registrations = CUnitRegistrations.read(File.read(path, encoding: "UTF-8"))
  report_unknown_cunit_registrations(base, path, registrations, errors)
  added = registrations.select { |entry| entry.callback && !existing.include?([entry.label, entry.callback]) }
  report_cunit_definitions(path, added, errors) unless added.empty?
end

begin
  abort "Usage: ruby harness/scripts/check_c_style.rb <base-sha>" unless ARGV.length == 1

  Dir.chdir(git("rev-parse", "--show-toplevel").chomp)
  base = git("rev-parse", "--verify", "--end-of-options", "#{ARGV[0]}^{commit}").strip
  errors = []
  formatter = ENV.fetch("CLANG_FORMAT", "clang-format")
  paths = changed_paths(base)
  source_changes = []
  paths.each do |path, previous|
    vendor_paths = [path, previous].compact.select { |name| name == "third_party" || name.start_with?("third_party/") }
    if !vendor_paths.empty?
      vendor_paths.each { |name| errors << "#{name}: vendored content must remain unchanged" }
    elsif path.end_with?(".c", ".h")
      if File.symlink?(path)
        errors << "#{path}: C source must be a regular file"
      elsif File.file?(path)
        ranges = changed_lines(base, path, previous)
        source_changes << [path, ranges] unless ranges.empty?
      end
    end
  end
  check_formatter_version(formatter) unless source_changes.empty?
  source_changes.each { |path, ranges| check_source(path, ranges, formatter, errors) }
  if paths.any? { |path, _| path == CUnitRegistrations::PATH }
    check_cunit_registrations(base, errors)
  end
  abort errors.join("\n") unless errors.empty?

  puts "C style and vendor boundary: PASS"
rescue ArgumentError, IndexError, REXML::ParseException, SystemCallError => error
  abort error.message
end
