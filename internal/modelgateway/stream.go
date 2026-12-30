package modelgateway

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
)

var errSize = errors.New("response_too_large")

// Only the completed response provides replayable output.
// In particular, a tool .done event cannot trigger execution.
func readStream(r io.Reader, c Config) (Turn, error) {
	limited := &io.LimitedReader{R: r, N: int64(c.MaxResponseBytes) + 1}
	br := bufio.NewReader(limited)
	state := stream{cfg: c}
	var frame bytes.Buffer
	first := true
	for {
		fragment, err := br.ReadSlice('\n')
		if limited.N == 0 || frame.Len()+len(fragment) > c.MaxEventBytes {
			return Turn{}, errSize
		}
		if first && frame.Len() == 0 {
			start := bytes.TrimSpace(bytes.TrimPrefix(fragment, []byte("\xef\xbb\xbf")))
			if len(start) != 0 {
				switch start[0] {
				case '{', '[':
					return Turn{}, nonstreamJSON(io.MultiReader(bytes.NewReader(start), br), c.MaxEventBytes)
				case '<':
					return Turn{}, errors.New("nonstream_markup")
				}
			}
		}
		if err == io.EOF {
			return Turn{}, errors.New("stream_incomplete")
		}
		if err != nil && err != bufio.ErrBufferFull {
			return Turn{}, errors.New("stream_read_failed")
		}
		frame.Write(fragment)
		if err == bufio.ErrBufferFull {
			continue
		}
		b := frame.Bytes()
		if !bytes.HasSuffix(b, []byte("\n\n")) && !bytes.HasSuffix(b, []byte("\n\r\n")) {
			continue
		}
		if first {
			b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
			first = false
		}
		e, err := parseEvent(b, c.SIWC)
		frame.Reset()
		if err != nil {
			return Turn{}, err
		}
		if e == nil {
			continue
		}
		if err := state.consume(e); err != nil {
			return Turn{}, err
		}
		if e.Type == "response.completed" {
			return state.complete(e.Response)
		}
	}
}

// Classify a non-streaming 200 response for the operator. Never return
// provider fields in an error or treat a JSON document as a completed turn.
func nonstreamJSON(r io.Reader, limit int) error {
	var doc struct {
		Object string          `json:"object"`
		Type   string          `json:"type"`
		Error  json.RawMessage `json:"error"`
	}
	if json.NewDecoder(io.LimitReader(r, int64(limit))).Decode(&doc) == nil {
		switch {
		case doc.Type == "error" || len(doc.Error) != 0 && string(doc.Error) != "null":
			return errors.New("nonstream_error_document")
		case doc.Object == "response":
			return errors.New("nonstream_response_document")
		case doc.Type == "response.completed":
			return errors.New("unframed_completed_event")
		}
	}
	return errors.New("nonstream_json")
}

type event struct {
	Type      string      `json:"type"`
	Response  *response   `json:"response"`
	Item      *outputItem `json:"item"`
	ItemID    string      `json:"item_id"`
	Index     *int        `json:"output_index"`
	Delta     string      `json:"delta"`
	Arguments string      `json:"arguments"`
	Name      string      `json:"name"`
}

func parseEvent(frame []byte, strictFields bool) (*event, error) {
	var name string
	var data bytes.Buffer
	for line := range bytes.SplitSeq(frame, []byte("\n")) {
		line = bytes.TrimSuffix(line, []byte("\r"))
		field, value, delimited := bytes.Cut(line, []byte(":"))
		if strictFields && len(line) > 0 && !delimited {
			return nil, errors.New("invalid_stream_field")
		}
		value = bytes.TrimPrefix(value, []byte(" "))
		switch string(field) {
		case "", "id", "retry":
			// Comments and delivery metadata do not affect a single request.
		case "event":
			if name != "" && name != string(value) {
				return nil, errors.New("conflicting_event_type")
			}
			name = string(value)
		case "data":
			data.Write(value)
			data.WriteByte('\n')
		default:
			if strictFields {
				return nil, errors.New("invalid_stream_field")
			}
		}
	}
	if data.Len() == 0 {
		return nil, nil
	}
	payload := bytes.Trim(data.Bytes(), " \r\n\t")
	if bytes.Equal(payload, []byte("[DONE]")) {
		return nil, errors.New("stream_incomplete")
	}
	if !uniqueJSON(payload) {
		return nil, errors.New("invalid_event_json")
	}
	// Inspect the discriminator before decoding variant-specific fields.
	// Progress events may reuse names such as delta with a different shape.
	var header struct {
		Type     string    `json:"type"`
		Response *response `json:"response"`
		ItemID   string    `json:"item_id"`
		Index    *int      `json:"output_index"`
	}
	if err := json.Unmarshal(payload, &header); err != nil {
		return nil, errors.New("invalid_event_envelope")
	}
	if header.Type == "" {
		return nil, errors.New("invalid_event_type")
	}
	if name != "" && name != "message" && name != header.Type {
		return nil, errors.New("conflicting_event_type")
	}
	e := event{Type: header.Type, Response: header.Response, ItemID: header.ItemID, Index: header.Index}
	switch e.Type {
	case "response.output_item.added", "response.output_item.done":
		if json.Unmarshal(payload, &e) != nil {
			return nil, errors.New("invalid_item_event")
		}
	case "response.function_call_arguments.delta", "response.function_call_arguments.done":
		if json.Unmarshal(payload, &e) != nil {
			return nil, errors.New("invalid_argument_event")
		}
	}
	return &e, nil
}

type stream struct {
	cfg                          Config
	responseID                   string
	observed                     map[int]*observedItem
	hasCall, deltaDone, itemDone bool
	callID, itemID               string
	index                        *int
	delta                        strings.Builder
	arguments                    string
}

// Only retain identity and completed message content for consistency checks.
// Indices are supplied by the provider, so never allocate a slice by index.
type observedItem struct {
	kind, id, phase string
	done            bool
	content         []contentPart
}

func (s *stream) observe(e *event, kind string) error {
	if e.Index == nil {
		// Some informational progress events have no item identity.
		if e.Item == nil && e.ItemID == "" {
			return nil
		}
		return errTurn
	}
	if *e.Index < 0 {
		return errTurn
	}
	if s.observed == nil {
		s.observed = make(map[int]*observedItem)
	}
	o := s.observed[*e.Index]
	if o == nil {
		o = &observedItem{kind: kind}
		s.observed[*e.Index] = o
	} else if o.kind != kind || o.done || e.Type == "response.output_item.added" {
		return errTurn
	}
	id := e.ItemID
	if item := e.Item; item != nil {
		if id != "" && id != item.ID || item.Role != "" && item.Role != "assistant" {
			return errTurn
		}
		id = item.ID
		o.done = e.Type == "response.output_item.done"
		if o.done && item.Status != "" && item.Status != "completed" ||
			!o.done && item.Status != "" && item.Status != "in_progress" {
			return errTurn
		}
		if kind == "message" {
			if o.phase != "" && o.phase != item.Phase || o.done && item.Role != "assistant" {
				return errTurn
			}
			o.phase = item.Phase
			if o.done {
				o.content = item.Content
			}
		}
	}
	if id != "" {
		if o.id != "" && o.id != id {
			return errTurn
		}
		o.id = id
	}
	return nil
}

func (s *stream) matchesOutput(index int, item outputItem) bool {
	o := s.observed[index]
	if o == nil {
		return true
	}
	delete(s.observed, index)
	if o.kind != item.Type || o.id != "" && o.id != item.ID {
		return false
	}
	if o.kind == "message" && (o.done || o.phase != "") && o.phase != item.Phase {
		return false
	}
	return o.kind != "message" || !o.done || slices.Equal(o.content, item.Content)
}

func (s *stream) identify(itemID string, index *int) bool {
	if !s.cfg.EnableShell {
		return false
	}
	if index != nil {
		if *index < 0 || s.index != nil && *s.index != *index {
			return false
		}
		s.index = index
	}
	if itemID != "" {
		if s.itemID != "" && s.itemID != itemID {
			return false
		}
		s.itemID = itemID
	}
	s.hasCall = true
	return true
}

func (s *stream) matchArguments(args string) bool {
	if len(args) > s.cfg.MaxArgumentBytes || args == "" || s.arguments != "" && s.arguments != args ||
		s.delta.Len() > 0 && s.delta.String() != args {
		return false
	}
	s.arguments = args
	return true
}

func (s *stream) matchCall(item outputItem, idx *int, done bool) bool {
	namespace := ""
	if s.cfg.SIWC {
		namespace = shellNamespace
	}
	if item.Name != "shell" || item.Namespace != namespace || item.Async ||
		item.Caller != nil && item.Caller.Type != "direct" || !safeID.MatchString(item.CallID) ||
		done && s.itemID != "" && s.itemID != item.ID ||
		s.callID != "" && s.callID != item.CallID || !s.identify(item.ID, idx) {
		return false
	}
	s.callID = item.CallID
	if done {
		return (item.Status == "" || item.Status == "completed") && s.matchArguments(item.Arguments)
	}
	return item.Arguments == "" && (item.Status == "" || item.Status == "in_progress")
}

func (s *stream) consume(e *event) error {
	if e.Response != nil && e.Response.ID != "" {
		if s.responseID != "" && s.responseID != e.Response.ID {
			return errors.New("conflicting_response_id")
		}
		s.responseID = e.Response.ID
	}
	switch e.Type {
	case "response.failed", "response.incomplete", "error":
		return errors.New("provider_incomplete")
	case "response.refusal.delta", "response.refusal.done":
		return errors.New("provider_refusal")
	case "response.output_item.added", "response.output_item.done":
		if e.Item == nil {
			return errors.New("invalid_item_event")
		}
		if err := s.observe(e, e.Item.Type); err != nil {
			return err
		}
		switch e.Item.Type {
		case "function_call":
			done := e.Type == "response.output_item.done"
			if s.itemDone || !done && s.hasCall || !s.matchCall(*e.Item, e.Index, done) {
				return errTurn
			}
			s.itemDone = done
		case "reasoning", "message":
		default:
			return errTurn
		}
	case "response.function_call_arguments.delta":
		if s.deltaDone || s.itemDone || !s.identify(e.ItemID, e.Index) {
			return errTurn
		}
		if s.delta.Len()+len(e.Delta) > s.cfg.MaxArgumentBytes {
			return errArguments
		}
		s.delta.WriteString(e.Delta)
	case "response.function_call_arguments.done":
		if s.deltaDone || s.itemDone || e.Name != "" && e.Name != "shell" ||
			!s.identify(e.ItemID, e.Index) || !s.matchArguments(e.Arguments) {
			return errTurn
		}
		s.deltaDone = true
	case "response.created", "response.in_progress", "response.queued", "response.completed",
		"response.compaction.compacting":
	case "response.content_part.added", "response.content_part.done", "response.output_text.delta",
		"response.output_text.done", "response.output_text.annotation.added":
		return s.observe(e, "message")
	case "response.reasoning_summary_part.added", "response.reasoning_summary_part.done",
		"response.reasoning_summary_text.delta", "response.reasoning_summary_text.done",
		"response.reasoning_text.delta", "response.reasoning_text.done":
		return s.observe(e, "reasoning")
	case "response.metadata", "codex.rate_limits", "codex.response.metadata":
		// Informational subscription events have no authority over the
		// local meter, model binding, history or tool admission.
		if !s.cfg.SIWC {
			return errors.New("unsupported_stream_event")
		}
	default:
		return errors.New("unsupported_stream_event")
	}
	return nil
}
