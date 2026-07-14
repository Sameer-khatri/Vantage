const express = require('express');
require('dotenv').config();
const Groq = require('groq-sdk');

const app = express();
const PORT = 3000;

app.use(express.json());
app.use(express.static('public'));

const groq = new Groq({ apiKey: process.env.GROQ_API_KEY });

// ── Input-type heuristics ──────────────────────────────────────────────────
// Each array holds regex patterns that are strong signals for that data type.
// We score how many signals match; if the wrong type scores clearly higher we
// short-circuit before the (slow + expensive) AI call.

const NMAP_SIGNALS = [
  /nmap scan report/i,
  /\d+\/(tcp|udp)\s+(open|closed|filtered)/i,
  /host is up/i,
  /not shown:\s*\d+/i,
  /port\s+state\s+service/i,
  /service info:/i,
  /os details:/i,
  /os info:/i,
];

const PACKET_SIGNALS = [
  /^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+\S+\s+HTTP\//im,
  /^HTTP\/[12]\.\d\s+\d{3}/im,
  /^Host:\s+\S+/im,
  /^Cookie:\s+/im,
  /^Authorization:\s+/im,
  /^User-Agent:\s+/im,
  /^Content-Type:\s+/im,
  /^Set-Cookie:\s+/im,
];

function scoreSignals(text, patterns) {
  return patterns.reduce((count, re) => count + (re.test(text) ? 1 : 0), 0);
}

// Returns true when text clearly matches `targetType` and has zero signals
// from the other type — avoids false positives on ambiguous text.
function clearlyLooksLike(targetType, text) {
  const nmapScore = scoreSignals(text, NMAP_SIGNALS);
  const packetScore = scoreSignals(text, PACKET_SIGNALS);
  if (targetType === 'nmap') return nmapScore >= 2 && packetScore === 0;
  if (targetType === 'packet') return packetScore >= 2 && nmapScore === 0;
  return false;
}

// ── Routes ─────────────────────────────────────────────────────────────────

app.get('/', (req, res) => {
  res.send('Vantage is running');
});

// POST /analyze — Nmap scan analysis
app.post('/analyze', async (req, res) => {
  const { scanOutput } = req.body;

  if (!scanOutput) {
    return res.status(400).json({ error: 'No scan output provided' });
  }

  // Guard: user pasted HTTP/packet data into the Nmap tab
  if (clearlyLooksLike('packet', scanOutput)) {
    return res.json({
      analysis:
        '⚠️ This looks like packet/HTTP request data, not an Nmap scan.\n\n' +
        'Switch to the **Wireshark Analyzer** tab to analyze this correctly.'
    });
  }

  try {
    const completion = await groq.chat.completions.create({
      model: 'openai/gpt-oss-120b',
      messages: [
        {
          role: 'system',
          content:
            'You are a security mentor teaching a beginner who understands basic networking and Linux but is new to cybersecurity. ' +
            'Review this Nmap scan output. Explain findings in plain, simple English — avoid unexplained jargon, and if you must use a technical term ' +
            '(like a CVE or a config directive), briefly explain what it means in parentheses. ' +
            'Be realistic about severity — do not treat minor/moderate findings as urgent emergencies; reserve strong language for genuinely severe issues. ' +
            'Keep the tone calm and educational, like explaining to someone learning, not writing an incident report. ' +
            'Use short paragraphs, not dense tables. End with 2-3 concrete, beginner-friendly next steps.'
        },
        {
          role: 'user',
          content: scanOutput
        }
      ]
    });

    const analysis = completion.choices[0].message.content;
    res.json({ analysis });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Something went wrong analyzing the scan' });
  }
});

// POST /analyze-packet — Wireshark/HTTP packet analysis
app.post('/analyze-packet', async (req, res) => {
  const { packetData } = req.body;

  if (!packetData) {
    return res.status(400).json({ error: 'No packet data provided' });
  }

  // Guard: user pasted Nmap output into the Wireshark tab
  if (clearlyLooksLike('nmap', packetData)) {
    return res.json({
      analysis:
        '⚠️ This looks like an Nmap scan result, not packet data.\n\n' +
        'Switch to the **Nmap Scanner** tab to analyze this correctly.'
    });
  }

  try {
    const completion = await groq.chat.completions.create({
      model: 'openai/gpt-oss-120b',
      messages: [
        {
          role: 'system',
          content:
            'You are a security mentor teaching a beginner who is new to reading network packets. ' +
            'Review this Wireshark packet capture data. Explain in plain, simple English what this packet is actually doing, ' +
            'what headers matter and why (like cookies, user-agent, host), and flag anything concerning — ' +
            'such as unencrypted sensitive data, exposed session tokens, or suspicious headers. ' +
            'Avoid unexplained jargon. Be realistic about severity, not alarmist. ' +
            'End with 2-3 concrete next steps a beginner could take.'
        },
        {
          role: 'user',
          content: packetData
        }
      ]
    });

    const analysis = completion.choices[0].message.content;
    res.json({ analysis });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Something went wrong analyzing the packet' });
  }
});

app.post('/analyze-request', async (req, res) => {
  const { requestData, previousAttempt, previousResult } = req.body;

  if (!requestData) {
    return res.status(400).json({ error: 'No request data provided' });
  }

  // Guard: reject if this looks like Nmap or packet-only data, not an HTTP request
  const looksLikeNmap = /PORT\s+STATE\s+SERVICE|Nmap scan report/i.test(requestData);
  if (looksLikeNmap) {
    return res.json({
      analysis: "⚠️ This looks like an Nmap scan result, not an HTTP request. Switch to the **Nmap Scanner** tab to analyze this correctly."
    });
  }

  try {
    let messages;

    if (!previousAttempt) {
      // First call — identify the injection point and suggest one payload
      messages = [
        {
          role: 'system',
          content: 'You are a security mentor guiding a beginner through manual exploitation testing. Given a raw HTTP request, identify the single most likely injectable parameter (form field, query param, cookie, header). Give ONE specific payload to try next. Format strictly: "Try this: <payload> in the <field> field. Why: <one sentence>." Keep it short — no more than 4 sentences total. Do not give a full report, just the next concrete step.'
        },
        { role: 'user', content: requestData }
      ];
    } else {
      // Follow-up — build on what happened
      messages = [
        {
          role: 'system',
          content: 'You are a security mentor guiding a beginner through manual exploitation testing, mid-chain. You already suggested one payload; the user tried it and reported a result. Based on what happened, give the NEXT specific payload to try — building logically on the previous attempt. Format: "Try this: <payload> in the <field> field. Why: <one sentence>." If the previous result suggests the vulnerability is confirmed, say so clearly instead of suggesting another payload. Keep it short — 3-5 sentences max.'
        },
        { role: 'user', content: `Original request:\n${requestData}\n\nPrevious payload tried:\n${previousAttempt}\n\nResult observed:\n${previousResult}` }
      ];
    }

    const completion = await groq.chat.completions.create({
      model: 'openai/gpt-oss-120b',
      messages
    });

    const analysis = completion.choices[0].message.content;
    res.json({ analysis });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Something went wrong analyzing the request' });
  }
});

app.listen(PORT, () => {
  console.log(`Vantage server listening on port ${PORT}`);
});
