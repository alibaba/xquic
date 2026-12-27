#!/usr/bin/env ruby
# frozen_string_literal: true

require "open3"
require_relative "c_unit_registrations"
require_relative "routing"

def require_hash(value, path, errors)
  errors << "#{path} must be a map" unless value.is_a?(Hash)
end

def require_nonempty_array(value, path, errors)
  unless value.is_a?(Array) && value.any?
    errors << "#{path} must be a non-empty list"
  end
end

def check_path_or_glob_exists(root, value, path, errors, optional: false)
  unless value.is_a?(String) && HarnessRouting.normalize_path(root, value) == value
    errors << "#{path} must be a repository path or glob"
    return
  end
  return if optional || Dir.glob(File.join(root, value), File::FNM_DOTMATCH).any?

  errors << "#{path} points to missing path or glob #{value}"
rescue ArgumentError => error
  errors << "#{path}: #{error.message}"
end

def route_features(modules)
  features = {}
  return features unless modules.is_a?(Hash)

  modules.each do |module_name, route|
    next unless route.is_a?(Hash)

    children = route["features"]
    next unless children.is_a?(Hash)

    children.each_key do |feature_name|
      features[feature_name.to_s] = module_name.to_s
    end
  end
  features
end

def validate_test_routing(root, data, errors)
  routing = data["test_routing"]
  require_hash(routing, "test_routing", errors)
  return unless routing.is_a?(Hash)

  modules = data.fetch("modules", {})
  module_names = modules.is_a?(Hash) ? modules.keys.map(&:to_s) : []
  feature_owners = route_features(modules)

  case_manifest_path = routing["case_manifest"]
  if check_file_exists(root, case_manifest_path, "test_routing.case_manifest", errors)
    validate_case_manifest(
      root,
      File.join(root, case_manifest_path.to_s),
      module_names,
      feature_owners,
      errors
    )
  end
end

def discover_case_runner(root, group, errors, group_path)
  runner_path = File.join(root, group["runner"].to_s)
  syntax_output, syntax_status = Open3.capture2e("bash", "-n", runner_path)
  unless syntax_status.success?
    errors << "#{group_path}.runner has shell syntax errors: #{syntax_output.lines.first.to_s.strip}"
    return []
  end

  output, status = Open3.capture2e(
    {
      "CASE_TEST_DISCOVER" => "1",
      "CASE_TEST_GROUP" => group["id"].to_s,
      "CASE_TEST_MODULE" => group["module"].to_s,
      "CASE_TEST_FEATURE" => group.fetch("feature", "").to_s
    },
    "bash",
    runner_path
  )
  unless status.success?
    errors << "#{group_path}.runner discovery failed: #{output.lines.first.to_s.strip}"
    return []
  end

  output.lines.each_with_object([]) do |line, names|
    fields = line.chomp.split("\t")
    names << fields[4] if fields[0] == "native_case"
  end
end

def validate_case_manifest(root, path, module_names, feature_owners, errors)
  manifest = HarnessRouting.read_yaml(path)
  relative = path.sub(root + "/", "")
  require_hash(manifest, relative, errors)
  return unless manifest.is_a?(Hash)

  errors << "#{relative}.version must be 1" unless manifest["version"] == 1
  groups = manifest["groups"]
  require_nonempty_array(groups, "#{relative}.groups", errors)
  return unless groups.is_a?(Array)

  ids = []
  port_offsets = []
  registered_by = Hash.new { |hash, key| hash[key] = [] }
  groups.each_with_index do |group, index|
    group_path = "#{relative}.groups[#{index}]"
    require_hash(group, group_path, errors)
    next unless group.is_a?(Hash)

    id = group["id"].to_s
    ids << id
    errors << "#{group_path}.id is required" if id.empty?

    module_name = group["module"].to_s
    unless module_names.include?(module_name)
      errors << "#{group_path}.module references unknown module #{module_name}"
    end

    feature_name = group["feature"].to_s
    if !feature_name.empty? && feature_owners[feature_name] != module_name
      errors << "#{group_path}.feature references unknown feature #{feature_name} for module #{module_name}"
    end

    runner_valid = check_file_exists(root, group["runner"], "#{group_path}.runner", errors)
    port_offset = group["port_offset"]
    unless port_offset.is_a?(Integer) && port_offset >= 0
      errors << "#{group_path}.port_offset must be a non-negative integer"
    end
    port_offsets << port_offset if port_offset.is_a?(Integer)

    require_nonempty_array(group["source_paths"], "#{group_path}.source_paths", errors)
    if group["source_paths"].is_a?(Array)
      group["source_paths"].each do |source_path|
        check_path_or_glob_exists(root, source_path, "#{group_path}.source_paths", errors)
      end
    end

    status = group["status"].to_s
    execution = group.fetch("execution", "pending").to_s
    unless %w[pending implemented].include?(execution)
      errors << "#{group_path}.execution must be pending or implemented"
    end

    next unless runner_valid

    discovered_cases = discover_case_runner(root, group, errors, group_path)
    if execution == "implemented" && status != "gap" && discovered_cases.empty?
      errors << "#{group_path}.runner must register at least one native case"
    end

    discovered_cases.each { |name| registered_by[name] << id }
  end

  duplicate_ids = ids.group_by { |value| value }.select { |_id, values| values.length > 1 }.keys
  errors << "#{relative}.groups has duplicate ids #{duplicate_ids.join(', ')}" unless duplicate_ids.empty?
  duplicate_offsets = port_offsets.group_by { |value| value }.select { |_offset, values| values.length > 1 }.keys
  unless duplicate_offsets.empty?
    errors << "#{relative}.groups has duplicate port_offset values #{duplicate_offsets.join(', ')}"
  end

  repeated_cases = registered_by.select { |_name, owners| owners.length > 1 }
  repeated_cases.each do |name, owners|
    errors << "#{relative} native case #{name} has multiple owners #{owners.sort.join(', ')}"
  end
end

def check_file_exists(root, relative, field, errors)
  HarnessRouting.context_file(root, relative)
  true
rescue ArgumentError, TypeError, SystemCallError => error
  errors << "#{field}: #{error.message}"
  false
end

def reject_unknown_fields(record, allowed, path, errors)
  (record.keys - allowed).each { |field| errors << "#{path}: unknown field #{field}" }
end

def string_list(record, key, path, errors)
  values = record.fetch(key, [])
  if values.is_a?(Array) && values.all? { |value| value.is_a?(String) && !value.empty? }
    return values
  end

  errors << "#{path}.#{key} must be a list of non-empty strings"
  []
end

def check_context_lists(root, record, path, errors, disclosed)
  %w[read references].each do |key|
    string_list(record, key, path, errors).each do |file|
      disclosed << file if check_file_exists(root, file, "#{path}.#{key}", errors)
    end
  end
end

def validate_tasks(root, tasks, errors, disclosed)
  require_hash(tasks, "tasks", errors)
  return unless tasks.is_a?(Hash)
  errors << "tasks must contain a task" if tasks.empty?

  registered = tasks.flat_map { |name, task| validate_task(root, name, task, errors, disclosed) }
  validate_registered_skills(root, registered, errors)
end

def validate_task(root, name, task, errors, disclosed)
  path = "tasks.#{name}"
  errors << "#{path}: invalid task name" unless HarnessRouting::NAME.match(name.to_s)
  require_hash(task, path, errors)
  return [] unless task.is_a?(Hash)

  reject_unknown_fields(task, %w[when module_context read references skills validation], path, errors)
  unless task["when"].is_a?(String) && !task["when"].strip.empty?
    errors << "#{path}.when must describe the task trigger"
  end
  unless %w[read references].include?(task.fetch("module_context", "read"))
    errors << "#{path}.module_context must be read or references"
  end
  check_context_lists(root, task, path, errors, disclosed)
  validate_validation(task["validation"], "#{path}.validation", errors) if task.key?("validation")
  string_list(task, "skills", path, errors)
end

def validate_registered_skills(root, registered, errors)
  skills = Dir.glob(File.join(root, "harness/skills/*/SKILL.md")).map do |file|
    File.basename(File.dirname(file))
  end
  (registered.uniq - skills).each { |name| errors << "unknown skill #{name}" }
  (skills - registered).each { |name| errors << "unregistered skill #{name}" }
  (skills & registered).each do |name|
    begin
      HarnessRouting.skill(root, name)
    rescue ArgumentError, Psych::Exception => error
      errors << error.message
    end
  end
end

def validate_validation(value, path, errors)
  require_hash(value, path, errors)
  return unless value.is_a?(Hash)

  reject_unknown_fields(value, %w[level command hints unit], path, errors)
  unless value.key?("level") || value.key?("command")
    errors << "#{path} must define level or command"
  end
  if value.key?("level") && !%w[build test targeted full harness].include?(value["level"])
    errors << "#{path}.level is unknown: #{value['level']}"
  end
  if value.key?("command") && (!value["command"].is_a?(String) || value["command"].strip.empty?)
    errors << "#{path}.command must be a non-empty string"
  end
  string_list(value, "hints", path, errors)
  string_list(value, "unit", path, errors)
end

def validate_routes(root, collection, root_path, errors, disclosed)
  require_hash(collection, root_path, errors)
  return unless collection.is_a?(Hash)
  errors << "modules must contain a module" if root_path == "modules" && collection.empty?

  collection.each do |name, route|
    validate_route(root, name, route, root_path, errors, disclosed)
  end
end

def validate_route(root, name, route, root_path, errors, disclosed)
  path = "#{root_path}.#{name}"
  errors << "#{path}: invalid route name" unless HarnessRouting::NAME.match(name.to_s)
  require_hash(route, path, errors)
  return unless route.is_a?(Hash)

  allowed = %w[paths optional_paths read references update_when validation submodules features feature_flags]
  reject_unknown_fields(route, allowed, path, errors)
  validate_route_paths(root, route, path, errors)
  check_context_lists(root, route, path, errors, disclosed)
  validate_validation(route["validation"], "#{path}.validation", errors) if route.key?("validation")
  validate_route_updates(root, route["update_when"], "#{path}.update_when", errors) if route.key?("update_when")
  validate_feature_scope(route, root_path, path, errors)
  HarnessRouting::NESTED_ROUTES.each do |key|
    validate_routes(root, route[key], "#{path}.#{key}", errors, disclosed) if route.key?(key)
  end
end

def validate_route_paths(root, route, path, errors)
  patterns = string_list(route, "paths", path, errors)
  optional = string_list(route, "optional_paths", path, errors)
  errors << "#{path} must define paths or optional_paths" if patterns.empty? && optional.empty?
  patterns.each { |entry| check_path_or_glob_exists(root, entry, "#{path}.paths", errors) }
  optional.each { |entry| check_path_or_glob_exists(root, entry, "#{path}.optional_paths", errors, optional: true) }
end

def validate_route_updates(root, updates, path, errors)
  require_hash(updates, path, errors)
  return unless updates.is_a?(Hash)

  updates.each_key do |trigger|
    string_list(updates, trigger, path, errors).each do |file|
      check_file_exists(root, file, "#{path}.#{trigger}", errors)
    end
  end
end

def validate_feature_scope(route, root_path, path, errors)
  feature = /\Amodules\.[^.]+\.features\z/.match(root_path)
  validation = route["validation"]
  if !feature && (route.key?("feature_flags") || (validation.is_a?(Hash) && validation.key?("unit")))
    errors << "#{path} must be a module feature to declare CMake flags or registered units"
  end
  if route.key?("features") && root_path != "modules"
    errors << "#{path}.features must be declared directly under a module"
  end
end

def validate_feature_profiles(root, modules, errors)
  return unless modules.is_a?(Hash)

  options, tests = feature_profile_catalogs(root)
  owners = {}
  modules.each do |module_name, route|
    next unless route.is_a?(Hash) && route["features"].is_a?(Hash)

    route["features"].each do |name, feature|
      path = "modules.#{module_name}.features.#{name}"
      errors << "#{path}: duplicate feature already owned by #{owners[name]}" if owners.key?(name)
      owners[name] = module_name
      validate_feature_profile(feature, path, options, tests, errors)
    end
  end
end

def feature_profile_catalogs(root)
  cmake = File.read(File.join(root, "CMakeLists.txt"), encoding: "UTF-8")
  units = File.read(File.join(root, CUnitRegistrations::PATH), encoding: "UTF-8")
  options = cmake.scan(/^\s*option\s*\(\s*([A-Za-z0-9_]+)/).flatten
  tests = CUnitRegistrations.read(units).map(&:label).compact
  [options, tests]
end

def validate_feature_profile(feature, path, options, tests, errors)
  return unless feature.is_a?(Hash)

  validate_feature_flags(feature, path, options, errors)
  validation = feature["validation"]
  return unless validation.is_a?(Hash)

  string_list(validation, "unit", "#{path}.validation", errors).each do |test_name|
    errors << "#{path}.validation.unit lists unknown CUnit test #{test_name}" unless tests.include?(test_name)
  end
end

def validate_feature_flags(feature, path, options, errors)
  string_list(feature, "feature_flags", path, errors).each do |flag|
    option, value = flag.split("=", 2)
    if value.to_s.empty? || !options.include?(option)
      errors << "#{path}.feature_flags lists unknown or invalid CMake option #{flag}"
    end
  end
end

begin
  root = HarnessRouting.utf8_path(File.realpath(ARGV.fetch(0)))
  data = HarnessRouting.read_yaml(File.join(root, HarnessRouting::FILE))
  abort "routing metadata must be a map" unless data.is_a?(Hash)

  errors = []
  disclosed = []
  errors << "routing version must be #{HarnessRouting::VERSION}" unless data["version"] == HarnessRouting::VERSION
  reject_unknown_fields(data, %w[version tasks modules test_routing], "routing", errors)
  validate_tasks(root, data["tasks"], errors, disclosed)
  validate_routes(root, data["modules"], "modules", errors, disclosed)
  validate_feature_profiles(root, data["modules"], errors)
  validate_test_routing(root, data, errors)

  specs = Dir.glob(File.join(root, "harness/spec/**/*.md")).map { |file| file[(root.length + 1)..-1] }
  (specs - disclosed).each { |spec| errors << "undisclosed specification #{spec}" }
  abort errors.uniq.join("\n") unless errors.empty?

  puts "harness routing and test registrations ok"
rescue ArgumentError, IndexError, Psych::Exception, SystemCallError => error
  abort error.message
end
