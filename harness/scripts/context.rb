#!/usr/bin/env ruby
# frozen_string_literal: true

require "json"
require "optparse"
require_relative "routing"

root = HarnessRouting.utf8_path(File.realpath(File.expand_path("../..", __dir__)))
options = {tasks: [], paths: []}
parser = OptionParser.new do |args|
  args.banner = "Usage: ruby harness/scripts/context.rb --list | --skills | --task TASK [--path PATH]"
  args.on("--list", "List task triggers") { options[:list] = true }
  args.on("--skills", "List skill metadata") { options[:skills] = true }
  args.on("--task TASK", "Select a task (repeatable)") { |task| options[:tasks] << task }
  args.on("--path PATH", "Select a repository path (repeatable)") { |path| options[:paths] << path }
  args.on("-h", "--help") { puts args; exit }
end

begin
  parser.parse!
  abort "unexpected arguments: #{ARGV.join(' ')}" unless ARGV.empty?
  data = HarnessRouting.read_yaml(File.join(root, HarnessRouting::FILE))
  tasks = data.fetch("tasks")
  result = {}

  if options[:list]
    result["tasks"] = tasks.map do |name, task|
      {"name" => name, "when" => task.fetch("when"), "skills" => task.fetch("skills", [])}
    end
  end
  if options[:skills]
    skill_names = tasks.values.flat_map { |task| task.fetch("skills", []) }.uniq.sort
    result["skills"] = skill_names.map do |name|
      pointer = HarnessRouting.skill(root, name)
      pointer.merge("tasks" => tasks.keys.select { |key| tasks[key].fetch("skills", []).include?(name) })
    end
  end
  if options[:tasks].empty?
    abort parser.to_s if result.empty? || !options[:paths].empty?
    puts JSON.pretty_generate(result)
    exit
  end
  abort "select tasks separately from discovery" unless result.empty?

  task_routes = options[:tasks].uniq.map do |name|
    abort "unknown task: #{name}; use --list" unless tasks.key?(name)
    [name, tasks.fetch(name)]
  end
  selected = task_routes.map(&:last)
  paths = options[:paths].map { |path| HarnessRouting.normalize_path(root, path) }.uniq
  modules = data.fetch("modules")
  routes_by_path = paths.map { |path| HarnessRouting.matching_routes(modules, [path]) }
  routes = routes_by_path.flatten(1).uniq
  reads = selected.flat_map { |task| task.fetch("read", []) }
  references = selected.flat_map { |task| task.fetch("references", []) }
  references += routes.flat_map { |_, route| route.fetch("references", []) }
  module_reads = routes.flat_map { |_, route| route.fetch("read", []) }
  references_only = selected.all? { |task| task["module_context"] == "references" }
  if references_only
    references = module_reads + references
  else
    reads += module_reads
  end
  skills = selected.flat_map { |task| task.fetch("skills", []) }.uniq.map do |name|
    HarnessRouting.skill(root, name)
  end
  reads += skills.map { |skill| skill.fetch("path") }
  validation_routes = task_routes + (references_only ? [] : routes)
  validation = validation_routes.each_with_object([]) do |(scope, route), hints|
    hints << {"scope" => scope}.merge(route["validation"]) if route.key?("validation")
  end
  updates = routes.each_with_object({}) do |(scope, route), owners|
    owners[scope] = route["update_when"] if route.key?("update_when")
  end

  puts JSON.pretty_generate(
    "tasks" => options[:tasks].uniq,
    "modules" => routes.map(&:first),
    "unmatched_paths" => paths.zip(routes_by_path).select { |_, matches| matches.empty? }.map(&:first),
    "read" => reads.uniq.map { |path| HarnessRouting.context_file(root, path) },
    "references" => (references.uniq - reads).map { |path| HarnessRouting.context_file(root, path) },
    "skills" => skills,
    "validation" => validation,
    "update_when" => updates
  )
rescue OptionParser::ParseError, KeyError, ArgumentError, Psych::Exception, SystemCallError => error
  abort error.message
end
