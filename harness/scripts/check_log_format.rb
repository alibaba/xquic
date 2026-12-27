# frozen_string_literal: true

# Check the format strings of the xqc_vsprintf() family: xqc_vsprintf() and
# every function or macro that hands it a format, such as xqc_log(),
# xqc_sprintf() and xqc_qlog_implement(). Their formats follow the grammar
# of xqc_vsprintf() in src/common/xqc_str.c, not that of printf(3). The check
# reads the modifiers and conversions that the formatter accepts from the
# case labels of its two switch statements and finds the wrappers by what
# they forward. It reports each format that the formatter would not read as
# written: a conversion that it prints as text without reading an argument,
# printf syntax such as %lld or %zu, a format that ends inside a conversion,
# and a part of a format that is not a string literal, such as PRIu64. It is
# lexical: it does not compare conversions with the types of their arguments,
# but for one case where an int is visible in the text. The length of "%*s"
# is read as a size_t, and an int there leaves the upper half of the length
# to whatever its stack slot held: the check reports an integer constant
# expression there, of literals or of macros that expand to one, and a cast
# to another type.

require "open3"
require_relative "c_source"

module LogFormat
  FORMATTER_PATH = "src/common/xqc_str.c"
  FORMATTER = "xqc_vsprintf"
  # the position of the format among the arguments of xqc_vsprintf()
  FORMATTER_FORMAT = 2
  # printf(3)'s length modifiers and conversions, for the formats written
  # for printf
  PRINTF_LENGTHS = "hlLjztq"
  PRINTF_CONVERSIONS = "diouxXeEfFgGaAcspn"
  KEYWORDS = %w[if for while switch return sizeof do else case].freeze
  # the tokens of an integer constant expression: literals, operators and
  # parentheses, and the names of the macros that expand to one
  INTEGER_LITERAL = /\A(?:0[xX]\h+|\d+)[uUlL]*\z/
  INTEGER_OPERATOR = %r{\A(?:<<|>>|[-+*/%&|^~()])\z}
  # a cast to an integer type: (int), (unsigned long), (uint32_t), ...
  CAST = /\A\(\s*((?:(?:const|signed|unsigned|short|long|int|char)\b\s*)+|[A-Za-z_]\w*_t)\s*\)\s*[\w(]/
  # a parameter declaration of a prototype or definition: a type and a name
  PARAMETER = /\A(?:\.\.\.|(?:(?:const|volatile|unsigned|signed|struct|union|enum)\s+)*
                [A-Za-z_]\w*(?:\s+|\s*\*[\s*]*)(?:const\s+\**\s*)?[A-Za-z_]\w*(?:\s*\[\w*\])?)\z/x
  VARIADIC = /\A(?:\#\#\s*)?__VA_ARGS__\z/
  ESCAPES = {"n" => "\n", "t" => "\t", "r" => "\r", "a" => "\a", "b" => "\b", "f" => "\f",
             "v" => "\v", "e" => "\e"}.freeze

  # The modifiers after which more can follow, those that end the modifiers
  # (their digits included), and the conversions. reads maps each modifier
  # that reads an argument to the type that its va_arg() reads; consumers
  # are the conversions that read one.
  Grammar = Struct.new(:modifiers, :final_modifiers, :conversions, :reads, :consumers)
  # Literal text of a format, with the source line of its bytes: lines
  # holds [first byte, line] pairs.
  Literal = Struct.new(:text, :path, :lines)
  # The argument of a call at a position.
  Argument = Struct.new(:index)
  # A token of an argument that is not a string literal, and its line.
  Token = Struct.new(:text, :line)
  # A function or macro that reads a format, which its template makes of
  # literal text and arguments of its calls. trailing: the arguments of a
  # call after the argument of its template's last part are the ones that
  # the conversions of that part read, in order.
  Entry = Struct.new(:name, :template, :trailing)
  # key tells apart the occurrences of a message on one line: the same
  # text of a wrapper reached through several of its calls is one.
  Finding = Struct.new(:path, :line, :message, :key)
  Function = Struct.new(:name, :format_index, :format_name, :body)
  Define = Struct.new(:name, :parameters, :variadic, :body)

  module_function

  def check(root)
    units = c_paths(root).map { |path| Unit.new(path, File.binread(File.join(root, path))) }
    formatter = units.find { |unit| unit.path == FORMATTER_PATH }
    raise ArgumentError, "#{FORMATTER_PATH}: missing" unless formatter

    grammar = grammar(formatter)
    entries = entries(units)
    pattern = entry_pattern(entries)
    constants = constants(units)
    findings = []
    units.each { |unit| check_unit(unit, entries, pattern, grammar, constants, findings) }
    findings = findings.uniq { |finding| [finding.path, finding.line, finding.message, finding.key] }
    [findings.sort_by { |finding| [finding.path, finding.line, finding.message] }, grammar, entries]
  end

  # The object-like macros that expand to an integer constant expression,
  # and their bodies; the first definition of a name counts.
  def constants(units)
    macros = units.each_with_object({}) { |unit, found| found.merge!(unit.macros) { |_, first, _| first } }
    constants = {}
    loop do
      added = macros.select { |name, body| !constants.key?(name) && integer_expression?(body, constants) }
      break if added.empty?

      constants.merge!(added)
    end
    constants
  end

  # An expression of integer literals and the macros of constants only: an
  # int, or another integer type that its suffixes give, never a size_t.
  def integer_expression?(code, constants)
    tokens = code.scan(/0[xX]\h+[uUlL]*|\d+[uUlL]*|[A-Za-z_]\w*|<<|>>|\S/)
    !tokens.empty? && tokens.any? { |token| !INTEGER_OPERATOR.match?(token) } &&
      tokens.all? do |token|
        INTEGER_LITERAL.match?(token) || INTEGER_OPERATOR.match?(token) || constants.key?(token)
      end
  end

  def c_paths(root)
    output, error, status = Open3.capture3("git", "-C", root, "ls-files", "-z", "--", "*.c", "*.h",
                                           binmode: true)
    raise ArgumentError, "git ls-files: #{error.strip}" unless status.success?

    output.force_encoding(Encoding::UTF_8).split("\0").reject do |path|
      file = File.join(root, path)
      path == "third_party" || path.start_with?("third_party/") || File.symlink?(file) || !File.file?(file)
    end.sort
  end

  # The grammar of xqc_vsprintf(): the case labels of its first switch
  # (*fmt) are the modifiers, those whose case continues the loop letting
  # another modifier follow, and the labels of the second one are the
  # conversions. Any other character takes the default branch, which prints
  # it and reads no argument.
  def grammar(unit)
    definition = unit.code.match(/^#{FORMATTER}\s*\([^;{]*\)\s*\{/)
    raise ArgumentError, "#{unit.path}: no definition of #{FORMATTER}()" unless definition

    open = definition.end(0) - 1
    body = open...unit.block_end(open)
    switches = []
    unit.structure.scan(/\bswitch\s*\(\s*\*fmt\s*\)\s*\{/) do
      offset = Regexp.last_match.end(0) - 1
      switches << offset if body.cover?(offset)
    end
    unless switches.length == 2
      raise ArgumentError, "#{unit.path}: #{FORMATTER}() has #{switches.length} switch (*fmt), not 2"
    end

    modifiers = unit.case_blocks(switches[0])
    conversions = unit.case_blocks(switches[1])
    if modifiers.empty? || conversions.empty?
      raise ArgumentError, "#{unit.path}: no case labels in the switch statements of #{FORMATTER}()"
    end

    continuing = modifiers.select { |_, block| /\bcontinue\s*;\z/.match?(block) }.keys
    reads = modifiers.filter_map { |char, block| (type = va_arg_type(block)) && [char, type] }.to_h
    consumers = conversions.select { |_, block| va_arg_type(block) }.keys.join
    Grammar.new(continuing.join, (modifiers.keys - continuing).join, conversions.keys.join, reads, consumers)
  end

  # The type that the first va_arg() of a case block reads, if any.
  def va_arg_type(block)
    block[/\bva_arg\s*\(\s*\w+\s*,\s*([^()]*?)\s*\)/, 1]
  end

  # The formatter, the variadic functions that pass their format and their
  # arguments to it, and the macros that pass a format to any of them.
  def entries(units)
    entries = {FORMATTER => Entry.new(FORMATTER, [Argument.new(FORMATTER_FORMAT)], false)}
    formatter_call = /\b(#{FORMATTER})\s*\(/
    units.each do |unit|
      unit.functions.each do |function|
        next if function.name == FORMATTER || entries.key?(function.name)

        forwards = unit.calls(formatter_call, function.body).any? do |_, arguments|
          arguments[FORMATTER_FORMAT] && unit.text(arguments[FORMATTER_FORMAT]) == function.format_name
        end
        if forwards
          entries[function.name] = Entry.new(function.name, [Argument.new(function.format_index)], true)
        end
      end
    end
    loop do
      pattern = entry_pattern(entries)
      added = units.flat_map do |unit|
        unit.defines.filter_map do |define|
          next if entries.key?(define.name)

          unit.macro_entry(define, entries, pattern)
        end
      end
      break if added.empty?

      added.each { |entry| entries[entry.name] ||= entry }
    end
    entries
  end

  def entry_pattern(entries)
    /\b(#{entries.keys.sort_by { |name| -name.length }.map { |name| Regexp.escape(name) }.join("|")})\s*\(/
  end

  def check_unit(unit, entries, pattern, grammar, constants, findings)
    unit.structure.scan(pattern) do
      match = Regexp.last_match
      open = match.end(0) - 1
      next if match.begin(0).positive? && /[\w.>]/.match?(unit.structure[match.begin(0) - 1])

      arguments = unit.arguments(open)
      next if arguments.nil? || unit.declaration?(match.begin(0), arguments)

      check_call(unit, entries.fetch(match[1]), arguments, match.begin(0), unit.define_at(match.begin(0)),
                 grammar, constants, findings)
    end
  end

  # A call whose format takes a parameter of the enclosing wrapper forwards
  # it: the calls of the wrapper are checked instead.
  def check_call(unit, entry, arguments, offset, define, grammar, constants, findings)
    parts = []
    forwards = false
    entry.template.each do |part|
      if part.is_a?(Literal)
        parts << part
        next
      end
      argument = arguments[part.index]
      return unless argument

      unit.pieces(argument).each do |piece|
        if piece.is_a?(Literal)
          parts << piece
        elsif unit.forwarded?(piece.text, offset, define)
          forwards = true
        else
          findings << Finding.new(unit.path, piece.line,
                                  "#{entry.name}(): #{piece.text} in the format is not a string literal; " \
                                  "write the #{FORMATTER}() conversion instead", piece)
          return
        end
      end
    end
    return if forwards

    check_format(parts, grammar, entry.name, findings)
    check_lengths(unit, entry, arguments, grammar, constants, findings) if entry.trailing
  end

  # The arguments that a modifier reads, such as the length of "%*s". Only
  # the conversions of the call's own format are mapped to its arguments;
  # the check stops at the first conversion that the formatter does not
  # know, which check_format() reports.
  def check_lengths(unit, entry, arguments, grammar, constants, findings)
    part = entry.template.last
    return unless part.is_a?(Argument) && arguments[part.index]

    pieces = unit.pieces(arguments[part.index])
    return unless pieces.all?(Literal)

    text = pieces.map(&:text).join
    rest = arguments[(part.index + 1)..] || []
    each_conversion(text, grammar) do |start, index|
      return unless index && grammar.conversions.include?(text[index])

      text[(start + 1)...index].each_char.select { |char| grammar.reads.key?(char) }.each do |modifier|
        argument = rest.shift
        return unless argument

        check_length(unit, entry.name, text[start..index], modifier, grammar.reads[modifier], argument,
                     constants, findings)
      end
      rest.shift if grammar.consumers.include?(text[index])
    end
  end

  # An integer constant, or a cast to another type, where the formatter reads
  # a size_t, which an int does not fill on LP64 targets.
  def check_length(unit, name, spec, modifier, type, argument, constants, findings)
    code = unit.text(argument)
    what = if constants.key?(code)
             "#{code} is the integer constant #{constants[code]}"
           elsif integer_expression?(code, constants)
             "#{code} is an integer constant"
           elsif (cast = CAST.match(code)) && (cast = cast[1].split.join(" ")) != type
             "#{code} has the type #{cast}"
           end
    return unless what

    line = unit.line(argument.begin + unit.code[argument][/\A\s*/].length)
    findings << Finding.new(unit.path, line, "#{name}(): #{spec.inspect} reads the #{modifier.inspect} " \
                                             "argument as a #{type}, and #{what}: cast it to #{type}", argument)
  end

  def check_format(parts, grammar, name, findings)
    text = String.new(encoding: Encoding::BINARY)
    starts = []
    parts.each do |part|
      starts << text.bytesize
      text << part.text
    end
    each_conversion(text, grammar) do |start, index|
      location = locate(parts, starts, start)
      key = location_part(parts, starts, start)
      unless index
        findings << Finding.new(*location, "#{name}(): the format ends inside the conversion " \
                                           "#{text[start..].inspect}", key)
        next
      end

      conversion = text[index]
      spec = text[start..index]
      if !grammar.conversions.include?(conversion)
        findings << Finding.new(*location, "#{name}(): #{spec.inspect} is no #{FORMATTER}() conversion: " \
                                           "it prints #{conversion.inspect} and reads no argument", key)
      elsif PRINTF_LENGTHS.include?(conversion)
        tail = text[(index + 1)..][/\A[#{PRINTF_LENGTHS}]*[#{PRINTF_CONVERSIONS}]?/]
        unless tail.empty?
          findings << Finding.new(*location, "#{name}(): #{(spec + tail).inspect} is printf syntax: " \
                                             "#{FORMATTER}() reads #{spec.inspect} and prints " \
                                             "#{tail.inspect}", key)
        end
      end
    end
  end

  # Each conversion of a format: the offset of its '%' and the offset of the
  # character after its modifiers, nil when the format ends before it.
  def each_conversion(text, grammar)
    index = 0
    while (index = text.index("%", index))
      start = index
      index += 1
      index += 1 while digit?(text[index])
      while (char = text[index])
        if grammar.modifiers.include?(char)
          index += 1
        elsif grammar.final_modifiers.include?(char)
          index += 1
          index += 1 while digit?(text[index])
          break
        else
          break
        end
      end
      unless text[index]
        yield start, nil
        return
      end
      yield start, index
      index += 1
    end
  end

  def locate(parts, starts, offset)
    position = starts.rindex { |start| start <= offset }
    part = parts[position]
    local = offset - starts[position]
    [part.path, part.lines.reverse.find { |(byte, _)| byte <= local }[1]]
  end

  # The literal that holds the byte at offset, and the offset in it.
  def location_part(parts, starts, offset)
    position = starts.rindex { |start| start <= offset }
    [parts[position].object_id, offset - starts[position]]
  end

  def digit?(char)
    !char.nil? && char >= "0" && char <= "9"
  end

  def unescape(body)
    body.gsub(/\\(x\h+|[0-7]{1,3}|.)/m) do
      escape = Regexp.last_match(1)
      if escape.start_with?("x")
        (Integer(escape[1..], 16) & 0xff).chr(Encoding::BINARY)
      elsif /\A[0-7]/.match?(escape)
        (Integer(escape, 8) & 0xff).chr(Encoding::BINARY)
      else
        ESCAPES.fetch(escape, escape)
      end
    end
  end

  # One source file: its text with the comments blanked (code), and with
  # the string and character literals blanked as well (structure), both at
  # the offsets of the file.
  class Unit
    attr_reader :path, :code, :structure

    def initialize(path, source)
      @path = path
      @code = CSource.mask(source.b, keep_literals: true)
      @structure = CSource.mask(source.b)
      @line_starts = [0]
      @code.scan("\n") { @line_starts << Regexp.last_match.end(0) }
    end

    def line(offset)
      @line_starts.bsearch_index { |start| start > offset } || @line_starts.length
    end

    def text(range)
      @code[range].gsub(/\\\r?\n/, " ").strip
    end

    def block_end(open)
      depth = 0
      (open...@structure.length).each do |index|
        case @structure[index]
        when "{" then depth += 1
        when "}"
          depth -= 1
          return index + 1 if depth.zero?
        end
      end
      raise ArgumentError, "#{@path}:#{line(open)}: unbalanced braces"
    end

    # The labels of the switch statement whose body opens at open, with the
    # code of each case, the default case left out.
    def case_blocks(open)
      close = block_end(open) - 1
      labels = []
      depth = 0
      index = open + 1
      while index < close
        char = @structure[index]
        if char == "{"
          depth += 1
        elsif char == "}"
          depth -= 1
        elsif depth.zero? && (char == "c" || char == "d") && !/\w/.match?(@structure[index - 1]) &&
              (label = @code.match(/\G(?:case\s+'(\\.|[^'\\])'|default)\s*:/, index))
          labels << [label[1] && LogFormat.unescape(label[1]), index, label.end(0)]
          index = label.end(0)
          next
        end
        index += 1
      end
      blocks = {}
      labels.each_with_index do |(char, _, body), position|
        finish = position + 1 < labels.length ? labels[position + 1][1] : close
        blocks[char] = @structure[body...finish].strip if char
      end
      blocks
    end

    # The variadic functions defined here with a char * parameter right
    # before "...", the format they may forward.
    def functions
      @functions ||= begin
        found = []
        @structure.scan(/\b([A-Za-z_]\w*)\s*\(([^;{}()]*)\)\s*\{/m) do
          match = Regexp.last_match
          next if KEYWORDS.include?(match[1])

          parameters = match[2].split(",").map(&:strip)
          next unless parameters.length >= 2 && parameters.last == "..." &&
                      (format = parameters[-2][/\bchar\s*\*\s*([A-Za-z_]\w*)\z/, 1])

          open = match.end(0) - 1
          found << Function.new(match[1], parameters.length - 2, format, open...block_end(open))
        end
        found
      end
    end

    def defines
      scan_directives unless @defines
      @defines
    end

    # The object-like macros of this file and their bodies.
    def macros
      scan_directives unless @macros
      @macros
    end

    def scan_directives
      @defines = []
      @macros = {}
      @code.scan(CSource::DIRECTIVE) do
        directive = Regexp.last_match
        define = directive[0].match(/\A[ \t]*\#[ \t]*define[ \t]+([A-Za-z_]\w*)(\(([^)]*)\))?/)
        next unless define

        unless define[2]
          body = directive[0][define.end(0)..].gsub(/\\\r?\n/, " ").strip
          @macros[define[1]] ||= body
          next
        end
        parameters = define[3].split(",").map(&:strip)
        variadic = parameters.last == "..."
        parameters.pop if variadic
        @defines << Define.new(define[1], parameters, variadic,
                               (directive.begin(0) + define.end(0))...directive.end(0))
      end
    end

    def define_at(offset)
      defines.find { |define| define.body.cover?(offset) }
    end

    # The name and the argument ranges of each call that pattern, whose
    # first group is the name, finds in range.
    def calls(pattern, range)
      found = []
      @structure[range].scan(pattern) do
        match = Regexp.last_match
        arguments = arguments(range.begin + match.end(0) - 1)
        found << [match[1], arguments] if arguments
      end
      found
    end

    # The entry of a macro whose body calls an entry with a format made of
    # string literals and the macro's own parameters, at least one of them.
    def macro_entry(define, entries, pattern)
      calls(pattern, define.body).each do |callee, arguments|
        entry = entries.fetch(callee)

        variadic = arguments.index { |range| VARIADIC.match?(text(range)) }
        template = entry.template.flat_map do |part|
          next [part] if part.is_a?(Literal)
          next [Argument.new(define.parameters.length + part.index - variadic)] if define.variadic && variadic && part.index >= variadic
          break nil unless arguments[part.index]

          pieces = pieces(arguments[part.index]).map do |piece|
            next piece if piece.is_a?(Literal)

            index = define.parameters.index(piece.text)
            break nil unless index

            Argument.new(index)
          end
          break nil unless pieces

          pieces
        end
        next unless template&.any?(Argument)

        # __VA_ARGS__ ends the call, and the format of the macro's own call
        # is its last named parameter or the first of __VA_ARGS__, after
        # literal text only
        trailing = entry.trailing && define.variadic && variadic == arguments.length - 1 &&
                   template.last.is_a?(Argument) && template[0...-1].none?(Argument) &&
                   template.last.index >= define.parameters.length - 1
        return Entry.new(define.name, template, trailing)
      end
      nil
    end

    # The ranges of the arguments of the call whose parenthesis opens at
    # open, or nil if it does not close.
    def arguments(open)
      depth = 0
      start = open + 1
      ranges = []
      (open...@structure.length).each do |index|
        char = @structure[index]
        if "([{".include?(char)
          depth += 1
        elsif ")]}".include?(char)
          depth -= 1
          next unless depth.zero?

          ranges << (start...index) unless ranges.empty? && @structure[start...index].strip.empty?
          return ranges
        elsif char == "," && depth == 1
          ranges << (start...index)
          start = index + 1
        end
      end
      nil
    end

    # The parts of an argument: a Literal for its string literals, merged as
    # C concatenates them, and the text of each other token.
    def pieces(range)
      found = []
      @code[range].scan(/#{CSource::STRING}|\#\#|\\\r?\n|[A-Za-z_]\w*|\S/) do
        token = Regexp.last_match
        word = token[0]
        next if word == "##" || word.start_with?("\\")

        line = line(range.begin + token.begin(0))
        unless word.start_with?('"')
          found << Token.new(word, line)
          next
        end
        body = LogFormat.unescape(word[1...-1].gsub(/\\\r?\n/, ""))
        if found.last.is_a?(Literal)
          found.last.lines << [found.last.text.bytesize, line]
          found.last.text << body
        else
          found << Literal.new(String.new(body, encoding: Encoding::BINARY), @path, [[0, line]])
        end
      end
      found
    end

    # A prototype or definition rather than a call: every argument is a
    # parameter declaration, or the name follows #define.
    def declaration?(start, arguments)
      line_start = (@code.rindex("\n", start) || -1) + 1
      return true if /\A[ \t]*\#[ \t]*define[ \t]+\z/.match?(@code[line_start...start])

      !arguments.empty? && arguments.all? { |range| PARAMETER.match?(text(range)) }
    end

    # Whether name in a format is what the enclosing wrapper forwards: a
    # parameter or __VA_ARGS__ of a macro, or the format parameter of a
    # variadic function.
    def forwarded?(name, offset, define)
      return true if define && (VARIADIC.match?(name) || define.parameters.include?(name))

      functions.any? { |function| function.body.cover?(offset) && function.format_name == name }
    end
  end
end

if $PROGRAM_NAME == __FILE__
  begin
    abort "Usage: ruby harness/scripts/check_log_format.rb [<repository-root>]" if ARGV.length > 1

    findings, = LogFormat.check(ARGV.fetch(0, "."))
    unless findings.empty?
      lines = findings.map { |finding| "#{finding.path}:#{finding.line}: #{finding.message}" }
      count = findings.length
      abort((lines + ["Log formats: #{count} #{count == 1 ? 'problem' : 'problems'}"]).join("\n"))
    end
    puts "Log formats: PASS"
  rescue ArgumentError, IndexError, KeyError, SystemCallError => error
    abort error.message
  end
end
