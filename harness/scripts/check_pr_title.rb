# frozen_string_literal: true

# The title shapes of harness/development/delivery.md: an issue-closing title
# names the issue that the body closes with its "Fixes: #<issue>" line.
TITLE = /\A\[[+=~-]\](?:: | Fix #([1-9][0-9]*): )\S/

abort "Usage: ruby harness/scripts/check_pr_title.rb <title> <body-file>" unless ARGV.length == 2

begin
  title = ARGV[0].dup.force_encoding(Encoding::UTF_8)
  abort "PR title: title must be valid UTF-8" unless title.valid_encoding?
  body = File.read(ARGV[1], mode: "rb")
  match = TITLE.match(title)
  unless match
    abort "invalid pull request title: #{title} " \
          "(use [<change-id>]: <summary> or [<change-id>] Fix #<issue>: <summary>)"
  end

  issue = match[1]
  if issue && body.each_line.none? { |line| line.chomp == "Fixes: ##{issue}" }
    abort "the pull request body needs the line Fixes: ##{issue} for the issue in its title"
  end

  puts "PR title: PASS"
rescue SystemCallError => error
  abort "PR title: #{error.message}"
end
