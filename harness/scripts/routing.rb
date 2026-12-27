# frozen_string_literal: true

require "yaml"

module HarnessRouting
  FILE = "harness/routing.yml".freeze
  VERSION = 4
  NESTED_ROUTES = %w[submodules features].freeze
  NAME = /\A[a-z][a-z0-9_-]*\z/
  PRIVATE_ROOTS = %w[harness/private .ai-context .agents .claude build].freeze

  module_function

  def yaml(text)
    return YAML.safe_load(text) if YAML.respond_to?(:safe_load)

    # Older Psych can load the same plain metadata after rejecting aliases and tags.
    pending = [YAML.parse(text)].compact
    until pending.empty?
      node = pending.pop
      if node.is_a?(Psych::Nodes::Alias) || (node.respond_to?(:tag) && node.tag)
        raise ArgumentError, "routing YAML must not contain aliases or explicit tags"
      end
      pending.concat(node.children || [])
    end
    YAML.load(text)
  end

  def read_yaml(path)
    yaml(File.read(path, encoding: "UTF-8"))
  end

  def utf8_path(path)
    raise ArgumentError, "repository path must be a string" unless path.is_a?(String)

    path = path.dup.force_encoding(Encoding::UTF_8) unless path.encoding == Encoding::UTF_8
    raise ArgumentError, "repository path must be valid UTF-8" unless path.valid_encoding?

    path
  end

  def normalize_path(root, path)
    root = utf8_path(root)
    absolute = utf8_path(File.expand_path(utf8_path(path), root))
    unless absolute.start_with?(root + "/")
      raise ArgumentError, "outside repository: #{path}"
    end
    absolute[(root.length + 1)..-1]
  end

  def context_file(root, path)
    relative = normalize_path(root, path)
    if relative != path
      raise ArgumentError, "expected a public repository path: #{path}"
    end

    absolute = File.join(root, relative)
    unless File.file?(absolute)
      raise ArgumentError, "missing context or outside repository: #{path}"
    end
    resolved = normalize_path(root, File.realpath(absolute))
    if PRIVATE_ROOTS.any? { |prefix| [relative, resolved].any? { |name| name.start_with?(prefix + "/") } }
      raise ArgumentError, "private or generated context: #{path}"
    end
    relative
  end

  def skill(root, name)
    raise ArgumentError, "invalid skill name: #{name}" unless NAME.match(name.to_s)

    path = context_file(root, "harness/skills/#{name}/SKILL.md")
    metadata = skill_frontmatter(root, path)
    description = metadata["description"] if metadata.is_a?(Hash)
    unless description.is_a?(String) && description.include?("Use when") && metadata["name"] == name
      raise ArgumentError, "invalid skill frontmatter: #{path}"
    end
    {"name" => name, "description" => description, "path" => path}
  end

  def skill_frontmatter(root, path)
    lines = []
    File.foreach(File.join(root, path), encoding: "UTF-8") do |line|
      lines << line
      break if lines.length > 1 && line.strip == "---"
    end
    unless lines.first.to_s.strip == "---" && lines.length > 2 && lines.last.strip == "---"
      raise ArgumentError, "missing skill frontmatter: #{path}"
    end

    yaml(lines[1...-1].join)
  end

  def path_matches?(pattern, path)
    return true if pattern.end_with?("/*") && path == pattern[0...-2]

    File.fnmatch?(pattern, path, File::FNM_DOTMATCH)
  end

  def matching_routes(routes, paths, prefix = nil)
    routes.flat_map do |name, route|
      scope = [prefix, name].compact.join(".")
      children = NESTED_ROUTES.flat_map do |key|
        matching_routes(route.fetch(key, {}), paths, scope)
      end
      patterns = route.fetch("paths", []) + route.fetch("optional_paths", [])
      matched = patterns.any? { |pattern| paths.any? { |path| path_matches?(pattern, path) } }
      matched || !children.empty? ? [[scope, route]] + children : []
    end
  end
end
