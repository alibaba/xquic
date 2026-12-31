# frozen_string_literal: true

require "open3"

# Checks the lines that the working tree adds to a base commit: whitespace
# errors in scripts and build files, as git diff --check reports them, and
# misspellings, as codespell reports them, in all files but the translations.
# check_c_style.rb covers the whitespace of C and header lines.
WHITESPACE = "trailing-space,space-before-tab,tab-in-indent,blank-at-eof"
WHITESPACE_PATHS = %w[*.sh *.rb *.py *.yml *.yaml *.cmake *CMakeLists.txt].freeze
TRANSLATIONS = %w[docs/translation/ docs/docs-zh/].freeze
# TE is an HTTP header field, ECT an ECN codepoint, caf%C3%A9 a
# percent-encoded test value and clen the length of a CRYPTO frame in a
# case probe; the repository writes reencode and unparseable.
SPELLING_IGNORES = "te,ect,caf,clen,reencode,unparseable"
SPELLING_FOUND = 65

def git(*args)
  output, error, status = Open3.capture3("git", *args, binmode: true)
  abort error unless status.success?
  output
end

def whitespace_errors(base)
  output, error, status = Open3.capture3("git", "-c", "core.whitespace=#{WHITESPACE}", "diff", "--check",
                                         "--find-renames", base, "--", *WHITESPACE_PATHS, binmode: true)
  return [] if status.success?

  # git diff --check exits with 2 when it reports a problem.
  abort error unless status.exitstatus == 2
  output.force_encoding("UTF-8").lines.map(&:chomp).reject { |line| line.start_with?("+") }
end

def changed_paths(base)
  fields = git("diff", "--name-status", "--find-renames", "-z", base, "--").force_encoding("UTF-8").split("\0")
  changes = []
  while (status = fields.shift)
    path = fields.shift
    changes << (status.start_with?("R") ? [fields.shift, path] : [path, nil]) unless status.start_with?("D")
  end
  changes
end

def added_lines(base, path, previous)
  diff = git("--literal-pathspecs", "diff", "--no-ext-diff", "--no-textconv", "--no-color", "--find-renames",
             "--unified=0", "--diff-algorithm=myers", base, "--", *[previous, path].compact)
  diff.scan(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/).flat_map do |start, size|
    first = Integer(start, 10)
    (first...(first + (size ? Integer(size, 10) : 1))).to_a
  end
end

def spelling_hits(codespell, paths)
  output, error, status = Open3.capture3(codespell, "--quiet-level=3", "--check-hidden",
                                         "--ignore-words-list=#{SPELLING_IGNORES}", "--", *paths, binmode: true)
  return output.force_encoding("UTF-8").lines if [0, SPELLING_FOUND].include?(status.exitstatus)

  abort "codespell failed (#{status.exitstatus}): #{error.strip}"
rescue Errno::ENOENT
  abort "codespell not found (#{codespell}); install it or set CODESPELL"
end

# codespell reads whole files; keep its reports on the added lines.
def misspellings(added, codespell)
  added.keys.each_slice(256).flat_map do |paths|
    spelling_hits(codespell, paths).select do |hit|
      path = paths.find { |name| hit.start_with?("#{name}:") }
      line = path && hit[(path.length + 1)..-1][/\A\d+/]
      line && added.fetch(path).include?(Integer(line, 10))
    end.map(&:chomp)
  end
end

begin
  abort "Usage: ruby harness/scripts/check_added_lines.rb <base-sha>" unless ARGV.length == 1

  Dir.chdir(git("rev-parse", "--show-toplevel").chomp)
  base = git("rev-parse", "--verify", "--end-of-options", "#{ARGV[0]}^{commit}").strip
  errors = whitespace_errors(base)
  added = {}
  changed_paths(base).each do |path, previous|
    next if TRANSLATIONS.any? { |prefix| path.start_with?(prefix) } || File.symlink?(path) || !File.file?(path)

    lines = added_lines(base, path, previous)
    added[path] = lines unless lines.empty?
  end
  errors.concat(misspellings(added, ENV.fetch("CODESPELL", "codespell"))) unless added.empty?
  abort errors.join("\n") unless errors.empty?

  puts "Added lines: PASS (#{added.length} files)"
rescue ArgumentError, IndexError, SystemCallError => error
  abort error.message
end
