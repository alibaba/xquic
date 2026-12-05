# frozen_string_literal: true

require "open3"

def git(*args)
  output, error, status = Open3.capture3("git", *args)
  abort "PR change range: #{error.strip}" unless status.success?
  output
end

abort "Usage: ruby harness/scripts/check_change_range.rb <base-sha> <head-sha> <head-branch>" unless ARGV.length == 3

base, head, branch = ARGV
unless %r{\A(?:dev|fix|perf|doc)/.+\z}.match(branch) &&
       system("git", "check-ref-format", "refs/heads/#{branch}", out: File::NULL, err: File::NULL)
  abort "invalid development branch: #{branch} (use dev/, fix/, perf/, or doc/)"
end

[base, head].each do |sha|
  abort "PR change range: expected a full commit SHA, got #{sha}" unless /\A(?:[0-9a-f]{40}|[0-9a-f]{64})\z/.match(sha)
  git("rev-parse", "--verify", "#{sha}^{commit}")
end
merge_base = git("merge-base", base, head).strip
commits = git("rev-list", "--no-merges", "#{base}..#{head}", "--").lines.map(&:strip)
errors = []
commits.each do |commit|
  message = git("show", "-s", "--encoding=UTF-8", "--format=%B", commit).force_encoding("UTF-8")
  unless message.valid_encoding?
    errors << "#{commit}: commit message must be valid UTF-8"
    next
  end
  subject, separator = message.lines.first(2).map(&:chomp)
  if !subject || !/\A\[[+=~-]\]: \S.*\z/.match(subject)
    errors << "#{commit}: invalid commit subject: #{subject} (use [<type>]: <subject>)"
  elsif separator && !separator.empty?
    errors << "#{commit}: separate the commit subject from its body with a blank line"
  end
end
abort errors.join("\n") unless errors.empty?

puts "PR change range: PASS (#{branch}, #{commits.length} commits, merge base #{merge_base})"
