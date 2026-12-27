package cmd

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// helpWrapWidth 是 Flags 帮助文本的换行宽度（终端列数）。
// 超过该宽度的说明文本会换行，续行与说明列（第一个字的列位置）对齐。
const helpWrapWidth = 120

// runeWidth 返回 rune 的终端显示宽度：CJK 等全角字符占 2 列，其余占 1 列。
// pflag 自带的 wrap 按字节数计算宽度，对中文说明会错位，故自行实现。
func runeWidth(r rune) int {
	if r >= 0x1100 &&
		(r <= 0x115f || // Hangul Jamo init.
			r == 0x2329 || r == 0x232a ||
			(r >= 0x2e80 && r <= 0xa4cf && r != 0x303f) || // CJK ... Yi
			(r >= 0xac00 && r <= 0xd7a3) || // Hangul Syllables
			(r >= 0xf900 && r <= 0xfaff) || // CJK Compatibility Ideographs
			(r >= 0xfe30 && r <= 0xfe6f) || // CJK Compatibility Forms
			(r >= 0xff00 && r <= 0xff60) || // Fullwidth Forms
			(r >= 0xffe0 && r <= 0xffe6) ||
			(r >= 0x20000 && r <= 0x3fffd)) {
		return 2
	}
	return 1
}

// strWidth 返回字符串的终端显示宽度。
func strWidth(s string) int {
	w := 0
	for _, r := range s {
		w += runeWidth(r)
	}
	return w
}

// wrapUsage 将说明文本按显示宽度 wrapWidth 换行，返回不带缩进的各行
// （以 \n 分隔，无末尾换行）。显式换行符（\n）保留为断行点；自动换行
// 优先在空格处断行，超长 token 硬切。续行缩进由调用方按说明列补齐。
func wrapUsage(usage string, wrapWidth int) string {
	var out []string
	for _, para := range strings.Split(usage, "\n") {
		para = strings.TrimLeft(para, " \t")
		if para == "" {
			out = append(out, "")
			continue
		}
		line := ""
		lw := 0
		pendingSpace := false
		flush := func() {
			out = append(out, strings.TrimRight(line, " "))
			line, lw = "", 0
			pendingSpace = false
		}
		for _, r := range para {
			rw := runeWidth(r)
			if lw+rw > wrapWidth {
				// 超出宽度：优先在空格处断行，否则硬切（超长 token）
				if pendingSpace {
					flush()
					continue
				}
				flush()
			}
			if r == ' ' {
				// 空格暂存：若后续超宽则在此断行（空格丢弃），
				// 否则随下一个字符补回，保留词间空格
				pendingSpace = true
				continue
			}
			if pendingSpace {
				line += " "
				lw++
				pendingSpace = false
			}
			line += string(r)
			lw += rw
		}
		if line != "" {
			out = append(out, strings.TrimRight(line, " "))
		}
	}
	return strings.Join(out, "\n")
}

// defaultIsZeroValue 复刻 pflag 私有方法 defaultIsZeroValue 的逻辑：
// 默认值为该类型的零值时不显示 (default ...) 后缀。pflag 的 Value 实现
// 类型均为包内私有，无法跨包类型断言，故按 Value.Type() 字符串判断。
func defaultIsZeroValue(f *pflag.Flag) bool {
	switch f.Value.Type() {
	case "bool", "boolfunc":
		return f.DefValue == "false" || f.DefValue == ""
	case "duration":
		return f.DefValue == "0" || f.DefValue == "0s"
	case "int", "int8", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64", "count", "float32", "float64":
		return f.DefValue == "0"
	case "ip", "ipMask", "ipNet":
		return f.DefValue == "<nil>"
	default:
		return f.DefValue == ""
	}
}

// flagUsageLine 复刻 pflag FlagUsagesWrapped 的单行拼装逻辑
// （标志名 + 变量名 + NoOptDefVal + \x00 分隔符 + 说明 + 默认值）。
func flagUsageLine(f *pflag.Flag) string {
	line := ""
	if f.Shorthand != "" && f.ShorthandDeprecated == "" {
		line = fmt.Sprintf("  -%s, --%s", f.Shorthand, f.Name)
	} else {
		line = fmt.Sprintf("      --%s", f.Name)
	}
	varname, usage := pflag.UnquoteUsage(f)
	if varname != "" {
		line += " " + varname
	}
	if f.NoOptDefVal != "" {
		switch f.Value.Type() {
		case "string":
			line += fmt.Sprintf("[=\"%s\"]", f.NoOptDefVal)
		case "bool", "boolfunc":
			if f.NoOptDefVal != "true" {
				line += fmt.Sprintf("[=%s]", f.NoOptDefVal)
			}
		default:
			line += fmt.Sprintf("[=%s]", f.NoOptDefVal)
		}
	}
	line += "\x00"
	line += usage
	if !defaultIsZeroValue(f) {
		if f.Value.Type() == "string" {
			line += fmt.Sprintf(" (default %q)", f.DefValue)
		} else {
			line += fmt.Sprintf(" (default %s)", f.DefValue)
		}
	}
	if f.Deprecated != "" {
		line += fmt.Sprintf(" (DEPRECATED: %s)", f.Deprecated)
	}
	return line
}

// writeUsage 复刻 cobra 默认 usage 模板的渲染（Usage/Aliases/Examples/
// Available Commands/Flags/Global Flags 等段），唯一区别是 Flags 段改用
// flagUsagesAligned：说明换行时续行与说明列对齐。
func writeUsage(c *cobra.Command) error {
	w := c.ErrOrStderr()
	fmt.Fprintf(w, "Usage:")
	if c.Runnable() {
		fmt.Fprintf(w, "\n  %s", c.UseLine())
	}
	if c.HasAvailableSubCommands() {
		fmt.Fprintf(w, "\n  %s [command]", c.CommandPath())
	}
	if len(c.Aliases) > 0 {
		fmt.Fprintf(w, "\n\nAliases:\n  %s", c.NameAndAliases())
	}
	if c.HasExample() {
		fmt.Fprintf(w, "\n\nExamples:\n%s", c.Example)
	}
	if c.HasAvailableSubCommands() {
		fmt.Fprintf(w, "\n\nAvailable Commands:")
		for _, subcmd := range c.Commands() {
			if subcmd.IsAvailableCommand() || subcmd.Name() == "help" {
				name := subcmd.Name()
				pad := subcmd.NamePadding() - strWidth(name)
				if pad < 0 {
					pad = 0
				}
				fmt.Fprintf(w, "\n  %s%s %s", name, strings.Repeat(" ", pad), subcmd.Short)
			}
		}
	}
	if c.HasAvailableLocalFlags() {
		fmt.Fprintf(w, "\n\nFlags:\n%s", strings.TrimRight(flagUsagesAligned(c.LocalFlags()), " \t"))
	}
	if c.HasAvailableInheritedFlags() {
		fmt.Fprintf(w, "\n\nGlobal Flags:\n%s", strings.TrimRight(flagUsagesAligned(c.InheritedFlags()), " \t"))
	}
	if c.HasHelpSubCommands() {
		fmt.Fprintf(w, "\n\nAdditional help topics:")
		for _, subcmd := range c.Commands() {
			if subcmd.IsAdditionalHelpTopicCommand() {
				name := subcmd.CommandPath()
				pad := subcmd.CommandPathPadding() - strWidth(name)
				if pad < 0 {
					pad = 0
				}
				fmt.Fprintf(w, "\n  %s%s %s", name, strings.Repeat(" ", pad), subcmd.Short)
			}
		}
	}
	if c.HasAvailableSubCommands() {
		fmt.Fprintf(w, "\n\nUse \"%s [command] --help\" for more information about a command.", c.CommandPath())
	}
	fmt.Fprintln(w)
	return nil
}

// flagUsagesAligned 是 FlagUsages 的对齐替代实现：
// 说明列按所有标志行前缀的最大显示宽度对齐，说明文本超过
// helpWrapWidth 列时换行，且续行与说明列（第一个字）对齐，
// 而不是像 pflag 默认那样顶格或按字节宽度错位。
func flagUsagesAligned(f *pflag.FlagSet) string {
	type entry struct {
		prefix string
		usage  string
	}
	var entries []entry
	maxlen := 0
	f.VisitAll(func(flag *pflag.Flag) {
		if flag.Hidden {
			return
		}
		line := flagUsageLine(flag)
		sidx := strings.Index(line, "\x00")
		prefix := line[:sidx]
		if w := strWidth(prefix); w > maxlen {
			maxlen = w
		}
		entries = append(entries, entry{prefix, line[sidx+1:]})
	})

	// 说明列宽度 = 最长前缀 + 2 空格间隔；续行缩进对齐到该列。
	descCol := maxlen + 2
	var buf strings.Builder
	for _, e := range entries {
		indent := descCol - strWidth(e.prefix)
		// 换行宽度按说明列起算：续行从 descCol 列开始，可用宽度为
		// helpWrapWidth - descCol；首行同理（前缀+缩进恰好占 descCol 列）。
		wrapped := wrapUsage(e.usage, helpWrapWidth-descCol)
		lines := strings.Split(wrapped, "\n")
		buf.WriteString(e.prefix + strings.Repeat(" ", indent) + lines[0])
		for _, l := range lines[1:] {
			buf.WriteString("\n" + strings.Repeat(" ", descCol) + l)
		}
		buf.WriteString("\n")
	}
	return buf.String()
}
