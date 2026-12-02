# frozen_string_literal: true

require "open3"
require "rexml/document"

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

def line_number(starts, offset)
  starts.bsearch_index { |start| start > offset } || starts.length
end

def report_line_comments(path, lines, changed, errors)
  # C removes backslash-newline before tokenizing comments and literals.
  starts = []
  source = String.new(encoding: Encoding::BINARY)
  lines.each do |line|
    starts << source.bytesize
    source << line.b.sub(/\\\r?\n\z/, "")
  end
  tokens = %r{^[ \t]*\#[ \t]*(?:include(?:_next)?|import)[ \t]*<[^>\n]*> |
             /\*.*?(?:\*/|\z) | "(?:\\.|[^"\\\n])*" | '(?:\\.|[^'\\\n])*' | (//[^\n]*)}mx
  source.scan(tokens) do |(comment)|
    next unless comment

    offset = Regexp.last_match.begin(0)
    first = line_number(starts, offset)
    last = line_number(starts, offset + comment.bytesize - 1)
    line = (first..last).find { |number| changed[number] }
    errors << "#{path}:#{line}:1: use a block comment instead of a C line comment" if line
  end
end

def report_formatting(formatter, path, source, lines, ranges, changed, errors)
  args = [formatter, "--style=file:#{File.expand_path('.clang-format')}", "--assume-filename=#{path}",
          "--output-replacements-xml"]
  args.concat(ranges.map { |range| "--lines=#{range.begin}:#{range.end}" })
  output, stderr, status = Open3.capture3(*args, stdin_data: source, binmode: true)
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

  starts = [0]
  lines[0...-1].each { |line| starts << starts.last + line.bytesize }
  affected = result.elements.to_a("replacement").each_with_object([]) do |replacement, affected_lines|
    offset = Integer(replacement.attributes["offset"])
    length = Integer(replacement.attributes["length"])
    first = line_number(starts, offset)
    last = line_number(starts, offset + [length - 1, 0].max)
    line = (first..last).find { |number| changed[number] }
    affected_lines << line if line
  end
  affected.uniq.each do |line|
    errors << "#{path}:#{line}:1: format this change with clang-format"
  end
rescue Errno::ENOENT
  errors << "#{path}: clang-format not found (#{formatter}); install it or set CLANG_FORMAT"
end

def check_source(base, path, previous, formatter, errors)
  if File.symlink?(path)
    errors << "#{path}: C source must be a regular file"
    return
  end
  return unless File.file?(path)

  ranges = changed_lines(base, path, previous)
  return if ranges.empty?

  source = File.read(path, encoding: "UTF-8")
  raise ArgumentError, "#{path}: C source must be UTF-8" unless source.valid_encoding?

  lines = source.lines
  changed = {}
  ranges.each do |range|
    range.each do |number|
      changed[number] = true
      line = lines.fetch(number - 1).chomp
      errors << "#{path}:#{number}:81: line exceeds 80 columns" if line.length > 80
      errors << "#{path}:#{number}:1: use spaces instead of tabs" if line.include?("\t")
      errors << "#{path}:#{number}:1: remove trailing whitespace" if /[ \t]\z/.match(line)
    end
  end
  report_line_comments(path, lines, changed, errors)
  report_formatting(formatter, path, source, lines, ranges, changed, errors)
end

begin
  abort "Usage: ruby harness/scripts/check_c_style.rb <base-sha>" unless ARGV.length == 1

  Dir.chdir(git("rev-parse", "--show-toplevel").chomp)
  base = git("rev-parse", "--verify", "--end-of-options", "#{ARGV[0]}^{commit}").strip
  errors = []
  formatter = ENV.fetch("CLANG_FORMAT", "clang-format")
  changed_paths(base).each do |path, previous|
    vendor_paths = [path, previous].compact.select { |name| name == "third_party" || name.start_with?("third_party/") }
    if !vendor_paths.empty?
      vendor_paths.each { |name| errors << "#{name}: vendored content must remain unchanged" }
    elsif path.end_with?(".c", ".h")
      check_source(base, path, previous, formatter, errors)
    end
  end
  abort errors.join("\n") unless errors.empty?

  puts "C style and vendor boundary: PASS"
rescue ArgumentError, IndexError, REXML::ParseException, SystemCallError => error
  abort error.message
end
