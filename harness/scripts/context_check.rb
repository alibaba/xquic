# frozen_string_literal: true

require "open3"
require_relative "markdown_checks"
require_relative "routing"

def check_public_source(root, relative, errors)
  return if relative == "harness/scripts/context_check.rb"

  content = File.read(File.join(root, relative), encoding: "UTF-8")
  if %r{/(?:Users|home)/[A-Za-z0-9._-]+/}.match(content)
    errors << "#{relative}: user-specific absolute home path"
  end
  if %r{\.claude/skills|docs_ai/harness_manifest\.yml}.match(content)
    errors << "#{relative}: dependency on a retired agent adapter"
  end
  if %r{build/harness|harness/ai_docs/|harness/docs/|harness/pipelines/|harness/spec/harness-manifest\.yml}.match(content)
    errors << "#{relative}: reference to retired harness path"
  end
  if relative.start_with?("harness/skills/") &&
      %r{git@github\.com:|(?:ssh://git@|git://)github\.com/|https://github\.com/[^\s]+\.git}.match(content)
    errors << "#{relative}: resolve Git remotes from contributor configuration"
  end
end

def check_adapters(root, errors)
  tracked, = Open3.capture2("git", "-C", root, "ls-files", "-z", "--",
                           "CLAUDE.md", ".claude/", ".agents/", "harness/private/",
                           ".ai-context/harness/", binmode: true, err: File::NULL)
  tracked.force_encoding("UTF-8").split("\0").each do |path|
    errors << "#{path}: agent adapter or local harness state must remain untracked"
  end

  path = File.join(root, "CLAUDE.md")
  return unless File.file?(path)

  content = File.read(path, encoding: "UTF-8")
  unless content.include?("harness/")
    errors << "CLAUDE.md: local adapter must point to the repository harness"
  end
  check_public_source(root, "CLAUDE.md", errors)
end

def pr_body_paths(body)
  words = body.scan(/`([^`]*)`/).flatten.flat_map { |span| span.delete("\n").split }
  paths = words.map do |word|
    word.sub(/\A[A-Za-z_][A-Za-z0-9_]*=/, "").sub(%r{\A\./}, "")
        .gsub(/\A['"]|['",.;:)]\z/, "")
  end
  paths.reject { |path| path.start_with?("-", "$", "/", "http://", "https://") || /[<>]/.match(path) }
       .select { |path| path.include?("/") || path.end_with?(".md", ".rb", ".sh", ".yml", ".yaml") }
end

def check_pr_body(root, body_path, errors)
  return if body_path.to_s.empty?

  body = File.read(body_path, encoding: "UTF-8")
  pr_body_paths(body).each do |path|
    absolute = File.expand_path(path, root)
    unless absolute.start_with?(root + "/") && File.exist?(absolute)
      errors << "PR body references missing path #{path}"
    end
  end
rescue SystemCallError => error
  errors << "PR body: #{error.message}"
end

begin
  root = HarnessRouting.utf8_path(File.realpath(ARGV.fetch(0)))
  errors = []
  required = %w[
    AGENTS.md harness/README.md harness/routing.yml harness/config/run-state.md
    harness/development/README.md harness/development/coding.md
    harness/development/validation.md harness/development/case-ids.md
    harness/development/delivery.md harness/spec/architecture.md
    harness/decisions/records.md harness/scripts/context.rb
    harness/scripts/xqc_harness_check.sh harness/scripts/harness_manifest_check.rb
    harness/scripts/markdown_checks.rb harness/scripts/check_change_range.rb
    .clang-format harness/scripts/check_c_style.rb harness/scripts/c_source.rb
    harness/scripts/c_record_layout.rb harness/scripts/c_unit_registrations.rb
    scripts/validate.sh scripts/check_cunit_summary.sh tests/harness/harness_test.rb
  ]
  required.each { |file| errors << "missing #{file}" unless File.file?(File.join(root, file)) }
  entry = File.read(File.join(root, "AGENTS.md"), encoding: "UTF-8")
  errors << "AGENTS.md exceeds 60 lines" if entry.lines.length > 60
  unless entry.include?("harness/scripts/context.rb")
    errors << "AGENTS.md must expose context selection"
  end

  retired = %w[AGENT.md AGENTS.override.md openspec spec case_test
               docs_ai harness/ai_docs harness/docs harness/pipelines]
  retired.each do |path|
    absolute = File.join(root, path)
    if File.exist?(absolute) || File.symlink?(absolute)
      errors << "retired instruction or layout path: #{path}"
    end
  end
  check_adapters(root, errors)

  ignores = File.read(File.join(root, ".gitignore"), encoding: "UTF-8").lines.map(&:strip)
  %w[.ai-context/ build/ harness/private/].each do |path|
    errors << "local artifacts must be ignored: #{path}" unless ignores.include?(path)
  end
  %w[.github/workflows/build.yml scripts/validate.sh].zip(
    ["harness/scripts/xqc_harness_check.sh", HarnessRouting::FILE]
  ).each do |path, reference|
    source = File.read(File.join(root, path), encoding: "UTF-8")
    errors << "#{path} must reference #{reference}" unless source.include?(reference)
  end

  raw = %w[task.md plan.md progress.md failures.md handoff.md evidence.md issue-check.md]
  docs = %w[AGENTS.md README.md docs/API.md]
  sources = docs.dup
  Dir.glob(File.join(root, "harness/**/*")).each do |file|
    next unless File.file?(file)

    relative = file[(root.length + 1)..-1]
    next if relative.start_with?("harness/private/")

    name = File.basename(file)
    if raw.include?(name) || name.end_with?(".log", ".tmp")
      errors << "#{relative}: task artifacts belong under .ai-context/harness/"
    end
    docs << relative if name.end_with?(".md")
    sources << relative if name.end_with?(".md", ".rb", ".sh", ".yml", ".yaml")
  end
  Dir.glob(File.join(root, ".github/workflows/*.{yml,yaml}")).each do |file|
    sources << file[(root.length + 1)..-1] if File.file?(file)
  end
  Dir.glob(File.join(root, "include/**/*.h")).each do |header|
    File.foreach(header, encoding: "UTF-8").with_index(1) do |line, number|
      line.scan(%r{\bharness/spec/[\w./-]+\.md\b}).each do |contract|
        next if File.file?(File.join(root, contract))

        errors << "#{header[(root.length + 1)..-1]}:#{number}: missing contract #{contract}"
      end
    end
  end
  markdown = HarnessMarkdown.new(root)
  docs.each { |file| errors.concat(markdown.check(file)) }
  sources.each { |file| check_public_source(root, file, errors) }
  check_pr_body(root, ENV["XQC_PR_BODY_PATH"], errors)
  abort errors.uniq.join("\n") unless errors.empty?

  puts "harness layout and links ok"
rescue ArgumentError, IndexError, SystemCallError => error
  abort error.message
end
