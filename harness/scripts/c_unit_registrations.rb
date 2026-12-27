# frozen_string_literal: true

require_relative "c_source"

module CUnitRegistrations
  PATH = "tests/unittest/main.c".freeze
  NAME = /\Axqc_test_[a-z0-9]+(?:_[a-z0-9]+)+\z/
  CALL_START = /\bCU_add_test\s*\(/
  CALL = /#{CALL_START}\s*\w+\s*,\s*((?:#{CSource::STRING}\s*)+),\s*&?\s*(\w+)\s*\)/
  Registration = Struct.new(:label, :callback, :line, :last_line)

  module_function

  def read(source)
    code = CSource.mask_directives(CSource.mask(source, keep_literals: true))
    tokens = /#{CALL}|(#{CALL_START})|#{CSource::STRING}|#{CSource::CHARACTER}/
    code.to_enum(:scan, tokens).each_with_object([]) do |_, registrations|
      match = Regexp.last_match
      next unless match[2] || match[3]

      label = match[1] && match[1].scan(CSource::STRING).map { |part| part[1...-1] }.join
      first_line = code[0...match.begin(0)].count("\n") + 1
      ending = match[2] ? match.end(0) : expression_end(code, match.end(0))
      last_line = first_line + code[match.begin(0)...ending].count("\n")
      registrations << Registration.new(label, match[2], first_line, last_line)
    end
  end

  def definitions(source)
    code = CSource.mask_directives(CSource.mask(source))
    code.scan(/\bvoid\s+(xqc_test_\w+)\s*\(\s*void\s*\)\s*\{/).flatten
  end

  def expression_end(source, offset)
    depth = 1
    source[offset..-1].to_enum(:scan, /#{CSource::STRING}|#{CSource::CHARACTER}|[()]/).each do |token|
      ending = Regexp.last_match.end(0)
      depth += 1 if token == "("
      depth -= 1 if token == ")"
      return offset + ending if depth.zero?
    end
    offset
  end
end
