const JS_KEYWORDS = new Set([
  "async",
  "await",
  "break",
  "case",
  "catch",
  "class",
  "const",
  "continue",
  "default",
  "else",
  "export",
  "extends",
  "false",
  "for",
  "from",
  "function",
  "if",
  "import",
  "in",
  "let",
  "new",
  "null",
  "of",
  "return",
  "switch",
  "throw",
  "true",
  "try",
  "typeof",
  "undefined",
  "var",
  "while",
]);

/**
 * Push a token while coercing empty strings away and merging adjacent tokens
 * of the same type so the resulting DOM stays compact.
 */
function pushToken(tokens, type, value) {
  if (!value) return;
  const last = tokens[tokens.length - 1];
  if (last && last.type === type) {
    last.value += value;
  } else {
    tokens.push({ type, value });
  }
}

function readQuoted(src, start, quoteChar) {
  let i = start + 1;
  while (i < src.length) {
    const ch = src[i];
    if (ch === "\\") {
      i += Math.min(2, src.length - i);
      continue;
    }
    if (ch === quoteChar) {
      return i + 1;
    }
    if (quoteChar !== "`" && ch === "\n") {
      return i;
    }
    i += 1;
  }
  return src.length;
}

/**
 * Attempt to parse an HTML tag (<tag attr="val"> or </tag>) strictly so JS
 * relational comparisons like `a < b` are never misread as markup.
 */
function tryTokenizeHtmlTag(src, start) {
  if (src[start] !== "<") return null;
  let i = start + 1;
  const isClosing = src[i] === "/";
  if (isClosing) i += 1;

  if (i >= src.length || !/[A-Za-z]/.test(src[i])) return null;
  const tagNameStart = i;
  while (i < src.length && /[A-Za-z0-9-]/.test(src[i])) i += 1;
  const tagName = src.slice(tagNameStart, i);

  // An ASCII identifier immediately followed by '<' in JS might just be `a<b`.
  if (start > 0 && /[A-Za-z0-9_$]/.test(src[start - 1])) return null;

  const out = [];
  out.push({ type: "tag", value: src.slice(start, i) });

  while (i < src.length) {
    const ch = src[i];
    if (ch === "\n" || ch === "\r") {
      return null;
    }
    if (ch === " " || ch === "\t") {
      const wsStart = i;
      while (i < src.length && (src[i] === " " || src[i] === "\t")) i += 1;
      out.push({ type: "plain", value: src.slice(wsStart, i) });
      continue;
    }
    if (ch === ">") {
      out.push({ type: "tag", value: ">" });
      return { end: i + 1, tokens: out };
    }
    if (ch === "/" && src[i + 1] === ">") {
      out.push({ type: "tag", value: "/>" });
      return { end: i + 2, tokens: out };
    }
    if (!isClosing && /[A-Za-z_:]/.test(ch)) {
      const attrStart = i;
      while (i < src.length && /[A-Za-z0-9_.:-]/.test(src[i])) i += 1;
      out.push({ type: "attr", value: src.slice(attrStart, i) });
      while (i < src.length && (src[i] === " " || src[i] === "\t")) {
        out.push({ type: "plain", value: src[i] });
        i += 1;
      }
      if (src[i] === "=") {
        out.push({ type: "plain", value: "=" });
        i += 1;
        while (i < src.length && (src[i] === " " || src[i] === "\t")) {
          out.push({ type: "plain", value: src[i] });
          i += 1;
        }
        const valCh = src[i];
        if (valCh === '"' || valCh === "'") {
          const endStr = readQuoted(src, i, valCh);
          out.push({ type: "str", value: src.slice(i, endStr) });
          i = endStr;
        } else {
          const valStart = i;
          while (i < src.length && /[A-Za-z0-9_.:/-]/.test(src[i])) i += 1;
          if (i === valStart) return null;
          out.push({ type: "str", value: src.slice(valStart, i) });
        }
      }
      continue;
    }
    // Not a valid tag (likely JS comparison like `now < expiresAt`)
    return null;
  }
  return null;
}

function tokenizeJsAndMarkup(src) {
  const tokens = [];
  let i = 0;

  while (i < src.length) {
    // HTML comment <!-- ... -->
    if (src.startsWith("<!--", i)) {
      const close = src.indexOf("-->", i + 4);
      const end = close === -1 ? src.length : close + 3;
      pushToken(tokens, "cm", src.slice(i, end));
      i = end;
      continue;
    }

    // JS line comment // ...
    if (src[i] === "/" && src[i + 1] === "/") {
      const nl = src.indexOf("\n", i + 2);
      const end = nl === -1 ? src.length : nl;
      pushToken(tokens, "cm", src.slice(i, end));
      i = end;
      continue;
    }

    // JS block comment /* ... */
    if (src[i] === "/" && src[i + 1] === "*") {
      const close = src.indexOf("*/", i + 2);
      const end = close === -1 ? src.length : close + 2;
      pushToken(tokens, "cm", src.slice(i, end));
      i = end;
      continue;
    }

    // Strings & template literals
    if (src[i] === '"' || src[i] === "'" || src[i] === "`") {
      const end = readQuoted(src, i, src[i]);
      pushToken(tokens, "str", src.slice(i, end));
      i = end;
      continue;
    }

    // HTML tags in setup snippets
    if (src[i] === "<") {
      const parsedTag = tryTokenizeHtmlTag(src, i);
      if (parsedTag) {
        for (const t of parsedTag.tokens) {
          pushToken(tokens, t.type, t.value);
        }
        i = parsedTag.end;
        continue;
      }
      pushToken(tokens, "plain", "<");
      i += 1;
      continue;
    }

    // Numbers
    if (
      /[0-9]/.test(src[i]) &&
      (i === 0 || !/[A-Za-z0-9_$]/.test(src[i - 1]))
    ) {
      const slice = src.slice(i);
      const numMatch = slice.match(/^(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?)/);
      if (numMatch) {
        pushToken(tokens, "num", numMatch[0]);
        i += numMatch[0].length;
        continue;
      }
    }

    // Identifiers, keywords, and calls
    if (/[A-Za-z_$]/.test(src[i])) {
      const slice = src.slice(i);
      const idMatch = slice.match(/^[A-Za-z_$][A-Za-z0-9_$]*/);
      if (idMatch) {
        const word = idMatch[0];
        const nextChar = src[i + word.length];
        if (JS_KEYWORDS.has(word)) {
          pushToken(tokens, "kw", word);
        } else if (nextChar === "(") {
          pushToken(tokens, "fn", word);
        } else {
          pushToken(tokens, "plain", word);
        }
        i += word.length;
        continue;
      }
    }

    pushToken(tokens, "plain", src[i]);
    i += 1;
  }

  return tokens;
}

const DENY_JSON_STRINGS = new Set([
  "DENY",
  "SecurityError",
  "OperationError",
  "WRITE_ESCALATION_DENIED",
  "TOKEN_REVOKED",
  "TOKEN_EXPIRED",
  "TOKEN_EXHAUSTED",
  "PATH_TRAVERSAL_BLOCKED",
  "CROSS_SLICE_DENIED",
  "SW_NOT_CONTROLLING",
  "METHOD_NOT_ALLOWED",
]);

function tokenizeJson(src) {
  const tokens = [];
  let i = 0;

  while (i < src.length) {
    if (src[i] === '"') {
      const end = readQuoted(src, i, '"');
      const raw = src.slice(i, end);
      let j = end;
      while (j < src.length && (src[j] === " " || src[j] === "\t")) j += 1;
      if (src[j] === ":") {
        pushToken(tokens, "key", raw);
      } else {
        const inner = raw.slice(1, -1);
        if (inner === "ALLOW") {
          pushToken(tokens, "ok", raw);
        } else if (DENY_JSON_STRINGS.has(inner)) {
          pushToken(tokens, "deny", raw);
        } else {
          pushToken(tokens, "str", raw);
        }
      }
      i = end;
      continue;
    }

    if (
      (src[i] === "-" && /[0-9]/.test(src[i + 1] || "")) ||
      /[0-9]/.test(src[i])
    ) {
      const numMatch = src
        .slice(i)
        .match(/^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/);
      if (numMatch) {
        pushToken(tokens, "num", numMatch[0]);
        i += numMatch[0].length;
        continue;
      }
    }

    if (/[a-z]/.test(src[i]) && (i === 0 || !/[A-Za-z0-9_]/.test(src[i - 1]))) {
      const kwMatch = src.slice(i).match(/^(?:true|false|null)\b/);
      if (kwMatch) {
        pushToken(tokens, "kw", kwMatch[0]);
        i += kwMatch[0].length;
        continue;
      }
    }

    pushToken(tokens, "plain", src[i]);
    i += 1;
  }

  return tokens;
}

const WIRE_INLINE_PATTERN =
  /(\[[A-Za-z0-9][^\n\]]*\]|(?:\/cap\/|opfs:\/\/)[^\s,;)"']+|\b[0-9a-f]{2}(?: [0-9a-f]{2}){3,}\b|\b(?:SecurityError|OperationError|ALLOW|ALLOWED|DENY|BLOCKED|REVOKED|GET|HEAD|POST|DELETE|200|403|404|410|500|[A-Z][A-Z0-9_]+(?:_DENIED|_BLOCKED|_REVOKED|_EXPIRED|_EXHAUSTED|_MISMATCH|_NOT_CONTROLLING|_NOT_FOUND))\b)/g;

function classifyWireMatch(text) {
  if (text.startsWith("[")) return "cm";
  if (text.startsWith("/cap/") || text.startsWith("opfs://")) return "str";
  if (/^[0-9a-f]{2}(?: [0-9a-f]{2}){3,}$/.test(text)) return "num";
  if (text === "ALLOW" || text === "ALLOWED" || text === "200") return "ok";
  if (text === "GET" || text === "HEAD" || text === "POST" || text === "DELETE") {
    return "kw";
  }
  return "deny";
}

function tokenizeWireLine(tokens, line) {
  let cursor = 0;
  const headerMatch = line.match(
    /^(\s*)((?:X-Cap-[A-Za-z0-9-]+|Content-Type|detail):)/
  );
  if (headerMatch) {
    pushToken(tokens, "plain", headerMatch[1]);
    pushToken(tokens, "hdr", headerMatch[2]);
    cursor = headerMatch[0].length;
  }

  const rest = line.slice(cursor);
  WIRE_INLINE_PATTERN.lastIndex = 0;
  let lastIdx = 0;
  let match;
  while ((match = WIRE_INLINE_PATTERN.exec(rest)) !== null) {
    if (match.index > lastIdx) {
      pushToken(tokens, "plain", rest.slice(lastIdx, match.index));
    }
    pushToken(tokens, classifyWireMatch(match[0]), match[0]);
    lastIdx = match.index + match[0].length;
  }
  if (lastIdx < rest.length) {
    pushToken(tokens, "plain", rest.slice(lastIdx));
  }
}

function tokenizeWire(src) {
  const tokens = [];
  const lines = src.split("\n");
  for (let idx = 0; idx < lines.length; idx += 1) {
    if (idx > 0) pushToken(tokens, "plain", "\n");
    tokenizeWireLine(tokens, lines[idx]);
  }
  return tokens;
}

export function detectLanguage(source) {
  const src = String(source ?? "");
  const trimmed = src.trim();
  if (!trimmed) return "plain";

  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      JSON.parse(trimmed);
      return "json";
    } catch {
      if (
        trimmed.startsWith("{") &&
        /^\{\s*(?:"[^"]+"\s*:|\})/.test(trimmed)
      ) {
        return "json";
      }
    }
  }

  if (
    src.includes("X-Cap-") ||
    src.includes("[Direct Same-Origin") ||
    src.includes("[AES-256-GCM") ||
    src.includes("[Opaque Frame") ||
    /\b(?:ALLOW|DENY)\b/.test(src) ||
    src.includes("opfs://")
  ) {
    return "wire";
  }

  if (
    /(?:^|\n)\s*(?:export\s|import\s|const\s|let\s|async\s|function\s|await\s|\/\/|<!--|<[A-Za-z][A-Za-z0-9-]*[\s>])/.test(
      src
    )
  ) {
    return "js";
  }

  return "plain";
}

/**
 * Tokenize source text losslessly for CSP-safe span-based highlighting.
 * @param {string} source
 * @param {"auto" | "js" | "json" | "wire" | "plain"} [language]
 * @returns {Array<{ type: string, value: string }>}
 */
export function tokenizeCode(source, language = "auto") {
  const src = String(source ?? "");
  if (!src) return [];
  const lang = language === "auto" ? detectLanguage(src) : language;
  if (lang === "json") return tokenizeJson(src);
  if (lang === "wire") return tokenizeWire(src);
  if (lang === "js") return tokenizeJsAndMarkup(src);
  return [{ type: "plain", value: src }];
}

/**
 * Highlight a <code> element in place using DocumentFragment and text nodes only.
 * @param {HTMLElement | null} codeEl
 * @param {string} [sourceText]
 * @param {"auto" | "js" | "json" | "wire" | "plain"} [language]
 */
export function highlightElement(codeEl, sourceText, language = "auto") {
  if (!codeEl) return;
  const text =
    sourceText === undefined || sourceText === null
      ? codeEl.textContent ?? ""
      : String(sourceText);
  const effectiveLang =
    language === "auto"
      ? codeEl.dataset?.lang || "auto"
      : language;
  const tokens = tokenizeCode(text, effectiveLang);
  const doc = codeEl.ownerDocument;
  const fragment = doc.createDocumentFragment();

  for (const token of tokens) {
    if (token.type === "plain") {
      fragment.appendChild(doc.createTextNode(token.value));
    } else {
      const span = doc.createElement("span");
      span.className = `hl-${token.type}`;
      span.textContent = token.value;
      fragment.appendChild(span);
    }
  }

  codeEl.replaceChildren(fragment);
  if (codeEl.dataset) {
    codeEl.dataset.highlighted = "true";
  }
}
