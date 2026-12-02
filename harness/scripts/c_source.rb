# frozen_string_literal: true

module CSource
  STRING = /"(?:\\(?:\r?\n|.)|[^"\\\n])*"/
  CHARACTER = /'(?:\\(?:\r?\n|.)|[^'\\\n])*'/
  BLOCK_COMMENT = %r{/\*.*?(?:\*/|\z)}m
  LINE_COMMENT = %r{//(?:[^\n]*\\\r?\n)*[^\n]*}
  DIRECTIVE = /^[ \t]*\#(?:[^\n]*\\\r?\n)*[^\n]*/

  module_function

  def mask(source, keep_literals: false)
    tokens = /#{BLOCK_COMMENT}|#{LINE_COMMENT}|#{STRING}|#{CHARACTER}/
    source.gsub(tokens) do |token|
      keep_literals && !token.start_with?("/*", "//") ? token : blank(token)
    end
  end

  def blank(token)
    token.gsub(/[^\n]/, " ")
  end

  def mask_directives(source)
    source.gsub(DIRECTIVE) { |directive| blank(directive) }
  end

  def line_number(starts, offset)
    starts.bsearch_index { |start| start > offset } || starts.length
  end

  def line_starts(lines)
    starts = [0]
    lines[0...-1].each { |line| starts << starts.last + line.bytesize }
    starts
  end
end
