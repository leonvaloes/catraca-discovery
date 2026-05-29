package passive

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"text/tabwriter"
	"time"
)

type HTTPWatchOptions struct {
	Interface string
	Duration  time.Duration
	Writer    io.Writer
}

type HTTPGetEvent struct {
	Time    string
	SrcIP   string
	SrcPort string
	DstIP   string
	DstPort string
	Host    string
	Path    string
}

func WatchHTTPGets(ctx context.Context, options HTTPWatchOptions) error {
	if options.Writer == nil {
		return errors.New("writer obrigatorio")
	}
	tshark, err := exec.LookPath("tshark")
	if err != nil {
		return errors.New("tshark nao encontrado; instale Wireshark/TShark e Npcap no Windows")
	}
	if options.Duration <= 0 {
		options.Duration = 2 * time.Minute
	}

	watchCtx, cancel := context.WithTimeout(ctx, options.Duration)
	defer cancel()

	args := []string{
		"-l",
		"-Y", "http.request.method == \"GET\"",
		"-T", "fields",
		"-E", "separator=\t",
		"-e", "frame.time",
		"-e", "ip.src",
		"-e", "tcp.srcport",
		"-e", "ip.dst",
		"-e", "tcp.dstport",
		"-e", "http.host",
		"-e", "http.request.uri",
	}
	if strings.TrimSpace(options.Interface) != "" {
		args = append([]string{"-i", options.Interface}, args...)
	}

	cmd := exec.CommandContext(watchCtx, tshark, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}

	fmt.Fprintln(options.Writer, "Observando HTTP GET em tempo real. Query strings sao redigidas; headers, cookies, tokens e corpos nao sao coletados.")
	table := tabwriter.NewWriter(options.Writer, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "HORA\tORIGEM\tDESTINO\tHOST\tPATH")
	_ = table.Flush()

	errCh := make(chan string, 1)
	go func() {
		data, _ := io.ReadAll(stderr)
		errCh <- strings.TrimSpace(string(data))
	}()

	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		event := parseHTTPGetLine(scanner.Text())
		if event.SrcIP == "" || event.DstIP == "" {
			continue
		}
		fmt.Fprintf(table, "%s\t%s:%s\t%s:%s\t%s\t%s\n",
			shortTime(event.Time),
			event.SrcIP,
			valueOr(event.SrcPort, "-"),
			event.DstIP,
			valueOr(event.DstPort, "-"),
			valueOr(event.Host, "-"),
			valueOr(event.Path, "/"),
		)
		_ = table.Flush()
	}
	if err := scanner.Err(); err != nil {
		_ = cmd.Wait()
		return err
	}

	waitErr := cmd.Wait()
	stderrText := <-errCh
	if watchCtx.Err() == context.DeadlineExceeded {
		fmt.Fprintln(options.Writer, "Observacao encerrada por duracao configurada.")
		return nil
	}
	if waitErr != nil {
		if stderrText != "" {
			return fmt.Errorf("%w: %s", waitErr, stderrText)
		}
		return waitErr
	}
	return nil
}

func parseHTTPGetLine(line string) HTTPGetEvent {
	parts := strings.Split(line, "\t")
	for len(parts) < 7 {
		parts = append(parts, "")
	}
	return HTTPGetEvent{
		Time:    parts[0],
		SrcIP:   parts[1],
		SrcPort: parts[2],
		DstIP:   parts[3],
		DstPort: parts[4],
		Host:    parts[5],
		Path:    redactURI(parts[6]),
	}
}

func redactURI(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "/"
	}
	if idx := strings.Index(raw, "?"); idx >= 0 {
		if idx == 0 {
			return "/?[redacted]"
		}
		return raw[:idx] + "?[redacted]"
	}
	return raw
}

func shortTime(raw string) string {
	fields := strings.Fields(raw)
	if len(fields) >= 4 {
		return fields[3]
	}
	return valueOr(raw, "-")
}

func valueOr(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}
