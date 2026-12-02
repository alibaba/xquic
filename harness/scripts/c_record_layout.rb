# frozen_string_literal: true

require_relative "c_source"

module CRecordLayout
  RECORD_OPEN = /\b(?:struct|union)\b(?:\s+[A-Za-z_]\w*)?\s*\{/
  TOKENS = /#{RECORD_OPEN}|[{}();,\[\]]/
  TYPE_PREFIX = /\A[ \t]*[A-Za-z_]\w*(?:[ \t]+[A-Za-z_]\w*)*[ \t]*\z/
  MEMBER_SUFFIX = /\A[ \t]*(?:\*+[ \t]*)?[A-Za-z_]\w*(?:[ \t]*\[[^\]\n]*\])*[ \t]*(?::[^;\n]+)?;/
  Record = Struct.new(:start, :depth, :multiple, :last_line, :members)

  module_function

  def touched_groups(path, source, starts, changed, errors)
    code = CSource.mask_directives(CSource.mask(source.b))
    stack = []
    groups = []
    code.to_enum(:scan, TOKENS).each do |token|
      marker = Regexp.last_match
      if token.end_with?("{")
        stack << (token == "{" ? nil : Record.new(marker.end(0), 0, false, nil, []))
      elsif token == "}"
        record = stack.pop
        if record
          record.members.uniq.slice_when { |before, after| after != before + 1 }.each do |group|
            groups << group if group.any? { |line| changed[line] }
          end
        end
      elsif (record = stack.last)
        inspect_member(path, code, starts, changed, errors, record, token, marker)
      end
    end
    groups
  end

  def inspect_member(path, code, starts, changed, errors, record, token, marker)
    case token
    when "(", "[" then record.depth += 1
    when ")", "]" then record.depth -= 1
    when "," then record.multiple = true if record.depth.zero?
    when ";"
      return unless record.depth.zero?

      first = CSource.line_number(starts, code.index(/\S/, record.start))
      last = CSource.line_number(starts, marker.begin(0))
      if record.multiple || first == record.last_line
        line = (first..last).find { |number| changed[number] }
        errors << "#{path}:#{line}:1: declare one member per line" if line
      end
      record.members << first if first == last
      record.last_line = last
      record.start = marker.end(0)
      record.multiple = false
    end
  end

  def preserved_padding(groups, edits, source, starts)
    candidates = edits.select { |edit| shrinks_member_padding?(edit, source, starts) }
                      .group_by(&:first_line)
    groups.each_with_object([]) do |group, preserved|
      edits = group.map { |line| candidates.fetch(line, []) }
      next unless edits.all? { |entries| entries.length == 1 }

      edits = edits.flatten
      # A uniform reduction preserves the relative columns of every declaration.
      if edits.map { |edit| edit.length - edit.text.bytesize }.uniq.length == 1
        preserved.concat(edits)
      end
    end
  end

  def shrinks_member_padding?(edit, source, starts)
    return false unless edit.first_line == edit.last_line && edit.length > edit.text.bytesize
    return false unless /\A +\z/.match(source.byteslice(edit.offset, edit.length)) && /\A +\z/.match(edit.text)

    start = starts.fetch(edit.first_line - 1)
    prefix = source.byteslice(start, edit.offset - start)
    suffix_start = edit.offset + edit.length
    suffix_end = starts[edit.first_line] || source.bytesize
    suffix = source.byteslice(suffix_start, suffix_end - suffix_start)
    TYPE_PREFIX.match(prefix) && MEMBER_SUFFIX.match(suffix)
  end
end
