# frozen_string_literal: true

require "cgi"
require "open3"
require "uri"

class HarnessMarkdown
  FENCE = /\A {0,3}(`{3,}|~{3,})[ \t]*(.*?)\s*\z/
  # A matched code span consumes its contents before link targets are scanned.
  CODE_SPAN = /(?<!`)(`+)(?!`).*?(?<!`)\1(?!`)/m
  DESTINATION = /<[^>\n]*>|(?:\\.|[^()\s\\]|\((?:\\.|[^()\s\\])*\))+/
  TITLE = /"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\((?:\\.|[^)\\])*\)/
  LINK = /\]\(\s*(#{DESTINATION})(?:\s+(?:#{TITLE}))?\s*\)|^ {0,3}\[[^\]\n]+\]:[ \t]+(#{DESTINATION})/
  INLINE_TOKEN = /\\[\\`]|#{CODE_SPAN}|#{LINK}/
  HEADING = /\A {0,3}\#{1,6}[ \t]+(.+?)\s*\z/
  HTML_ANCHOR = /<a\b[^>]*\b(?:id|name)=["']([^"']+)["'][^>]*>/i
  UNDERSCORE_EMPHASIS = /(?<![\p{Alnum}_])(_{1,2})(?=\S)(.+?)(?<=\S)\1(?![\p{Alnum}_])/
  Document = Struct.new(:prose, :examples)

  def initialize(root)
    @root = root
    @documents = {}
    @anchors = {}
  end

  def check(relative)
    file = File.join(@root, relative)
    document = document_at(file)
    errors = []
    each_inline_block(document.prose) do |paragraph|
      paragraph.scan(INLINE_TOKEN) do |_ticks, inline, reference|
        target = inline || reference
        next unless target

        error = link_error(file, target)
        errors << "#{relative}: #{error}" if error
      end
    end
    document.examples.each do |line, source|
      output, status = Open3.capture2e({"BASH_ENV" => nil}, "bash", "-n", stdin_data: source)
      next if status.success?

      errors << "#{relative}:#{line}: invalid Bash example: #{output.lines.first.to_s.strip}"
    end
    errors
  end

  private

  # Code spans can cross lines inside one block. Isolate headings, list
  # items and quote containers before looking for matching backticks.
  def each_inline_block(prose)
    paragraph = +""
    quote_depth = 0
    list_marker = nil
    prose.each_line do |line|
      prefix = line[/\A(?: {0,3}>[ \t]?)+/].to_s
      depth = prefix.count(">")
      content = line[prefix.length..-1]
      standalone = HEADING.match(content) || /\A {0,3}(?:=+|-+|\*{3,}|_{3,})\s*\z/.match(content)
      blank = content.strip.empty?
      item = list_item_marker(content, paragraph.empty?, list_marker)
      if depth > quote_depth || item || standalone || blank
        yield paragraph unless paragraph.empty?
        paragraph.clear
        quote_depth = depth
        list_marker = item
      end
      if standalone
        yield content
      elsif !blank
        # An unmarked continuation line may still belong to the open quote.
        quote_depth = depth if paragraph.empty?
        paragraph << content
      end
    end
    yield paragraph unless paragraph.empty?
  end

  def list_item_marker(line, new_paragraph, current_marker)
    item = /\A {0,3}(?:(\d{1,9})([.)])|([-+*]))(?:[ \t]+|$)(.*)/.match(line)
    return unless item

    number, delimiter, bullet, body = item.captures
    marker = delimiter || bullet
    return marker if new_paragraph || marker == current_marker
    # Only a nonempty bullet or an ordered item starting at 1 interrupts prose.
    marker if !body.strip.empty? && (!number || number.to_i == 1)
  end

  def document_at(file)
    @documents[file] ||= HarnessMarkdown.parse(File.read(file, encoding: "UTF-8"))
  end

  def self.parse(source, indent_code: false)
    prose = []
    examples = []
    fence = nil
    example = nil
    source.each_line.with_index(1) do |line, number|
      marker = FENCE.match(line)
      if fence
        if marker && marker[2].empty? && marker[1].start_with?(fence)
          fence = nil
          example = nil
        else
          example[1] << line if example
          prose << "    #{line}" if indent_code
        end
      elsif marker
        prose << "\n"
        fence = marker[1]
        if marker[2] == "bash check"
          example = [number, String.new(encoding: "UTF-8")]
          examples << example
        end
      else
        prose << line
      end
    end
    Document.new(prose.join.gsub(/<!--.*?-->/m, ""), examples)
  end

  def link_error(file, target)
    href = target.sub(/\A<([^>]*)>\z/, '\\1')
    href = href.gsub(/\\([[:punct:]])/, '\\1')
    return if /\A(?:[a-z][a-z0-9+.-]*:|\/\/)/i.match(href)

    relative, _, fragment = href.partition("#")
    relative = URI::DEFAULT_PARSER.unescape(relative)
    destination = if relative.empty?
                    file
                  elsif relative.start_with?("/")
                    File.expand_path(".#{relative}", @root)
                  else
                    File.expand_path(relative, File.dirname(file))
                  end
    unless (destination == @root || destination.start_with?(@root + "/")) && File.exist?(destination)
      return "missing or external local link #{target}"
    end
    return if fragment.to_s.empty? || !File.file?(destination) || File.extname(destination).downcase != ".md"

    anchor = URI::DEFAULT_PARSER.unescape(fragment)
    "missing Markdown anchor #{target}" unless anchors(destination).include?(anchor)
  end

  def anchors(file)
    @anchors[file] ||= begin
      prose = document_at(file).prose
      used = {}
      headings(prose).each do |heading|
        slug = heading_slug(heading)
        anchor = slug
        suffix = 0
        while used.key?(anchor)
          suffix += 1
          anchor = "#{slug}-#{suffix}"
        end
        used[anchor] = true
      end
      used.keys + prose.scan(HTML_ANCHOR).flatten
    end
  end

  def headings(prose)
    previous = ""
    prose.lines.each_with_object([]) do |line, result|
      heading = HEADING.match(line)
      if heading
        result << heading[1].sub(/[ \t]+#+\z/, "")
      elsif /\A {0,3}(?:=+|-+)[ \t]*\r?\n?\z/.match(line) && /\A\p{Alnum}/.match(previous)
        result << previous
      end
      previous = line
    end
  end

  def heading_slug(heading)
    text = heading.gsub(/!?\[([^\]]*)\](?:\([^)]*\)|\[[^\]]*\])/, '\\1').gsub(/<[^>]*>/, "")
    text = text.split(/(`+[^`]*`+)/).map do |span|
      span.start_with?("`") ? span : span.gsub(UNDERSCORE_EMPHASIS, '\\2')
    end.join
    CGI.unescapeHTML(text).strip.downcase.gsub(/[^\p{Alnum}\p{M}_ -]/, "").tr(" ", "-")
  end
end
