# frozen_string_literal: true

require "date"
require "yaml"
require_relative "../../scripts/markdown_checks"

def sections(source)
  lines = HarnessMarkdown.parse(source, indent_code: true).prose.lines
  lines.slice_before(/^## /).select { |group| group.first.start_with?("## ") }
end

def filled_field?(lines, label)
  fields = lines.drop(1).slice_before(/^[A-Z][A-Za-z ]*:/).select { |group| group.first.start_with?(label) }
  return false unless fields.size == 1

  value = fields.first.join[label.length..-1].strip
  !value.empty? && !/\A<[^>]*>\z/m.match(value)
end

abort "Usage: ruby check_report.rb <report> <published-pr-url> <base-sha> <head-sha>" unless ARGV.length == 4
path, url, base, head = ARGV
abort "Expected full published Git SHAs" unless [base, head].all? { |sha| /\A[0-9a-f]{40}\z/.match(sha) }

begin
  report = File.read(path, encoding: "UTF-8")
  header = /\A---\r?\n(.*?)^---\r?\n/m.match(report)
  abort "Missing review metadata" unless header
  mapping = YAML.parse(header[1])&.root
  abort "Invalid review metadata" unless mapping.is_a?(Psych::Nodes::Mapping)
  names = mapping.children.each_slice(2).map { |key, _| key.value if key.is_a?(Psych::Nodes::Scalar) }
  abort "Ambiguous review metadata" if names.include?(nil) || names.uniq != names
  metadata = YAML.safe_load(header[1], permitted_classes: [Date, Time])
  {"review_target" => url, "reviewed_base" => base, "reviewed_head" => head}.each do |field, expected|
    abort "Published PR mismatch: #{field}" unless metadata[field] == expected
  end
  abort "Review did not pass" unless metadata["format_result"] == "pass" && metadata["pre_review_result"] == true

  skill = File.read(File.join(__dir__, "SKILL.md"), encoding: "UTF-8")
  expected = sections(skill).map { |lines| lines.first.strip }.grep(/^## \d+\. /)
  actual = sections(header.post_match)
  abort "Review sections do not match the skill" unless !expected.empty? && actual.map { |s| s.first.strip } == expected
  actual.each do |lines|
    statuses = lines.grep(/^Status:/).map(&:strip)
    unless statuses == ["Status: pass"] || statuses == ["Status: not-applicable"]
      abort "Missing, conflicting or blocking status in #{lines.first.strip}"
    end
    if statuses == ["Status: not-applicable"] && !filled_field?(lines, "Conclusion:")
      abort "Missing scope reason in #{lines.first.strip}"
    end
  end
  abort "Missing format evidence in section 2" unless filled_field?(actual.fetch(1), "Format evidence:")
  puts "Review SHA and recorded decisions: PASS"
rescue Psych::Exception, SystemCallError, ArgumentError => error
  abort error.message
end
