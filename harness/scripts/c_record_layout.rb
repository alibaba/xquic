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
      case token
      when "{"
        stack << nil
      when "}"
        record = stack.pop
        groups.concat(changed_member_groups(record.members, changed)) if record
      when RECORD_OPEN
        stack << Record.new(marker.end(0), 0, false, nil, [])
      else
        record = stack.last
        inspect_member(path, code, starts, changed, errors, record, token, marker) if record
      end
    end
    groups
  end

  def changed_member_groups(members, changed)
    members.uniq.slice_when { |before, after| after != before + 1 }
           .select { |group| group.any? { |line| changed[line] } }
  end

  def inspect_member(path, code, starts, changed, errors, record, token, marker)
    case token
    when "(", "[" then record.depth += 1
    when ")", "]" then record.depth -= 1
    when "," then record.multiple = true if record.depth.zero?
    when ";"
      finish_member(path, code, starts, changed, errors, record, marker) if record.depth.zero?
    end
  end

  def finish_member(path, code, starts, changed, errors, record, marker)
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

  def preserved_padding(groups, edits, source, starts)
    candidates = edits.select { |edit| shrinks_member_padding?(edit, source, starts) }
                      .group_by(&:first_line)
    groups.flat_map { |group| uniform_padding_edits(group, candidates) }
  end

  def uniform_padding_edits(group, candidates)
    per_line = group.map { |line| candidates.fetch(line, []) }
    return [] unless per_line.all? { |entries| entries.length == 1 }

    edits = per_line.flatten
    # A uniform reduction preserves the relative columns of every declaration.
    reductions = edits.map { |edit| edit.length - edit.text.bytesize }.uniq
    return [] unless reductions.length == 1

    edits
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
