# Model cost estimate

Applying OpenAI's published Standard API rates on December 21, 2026 to the [recorded Codex usage](usage.json) gives an estimated **$31.56** for the four agent sessions across all four stages.

| Model | Sessions | New input tokens | Cached input tokens | Output tokens | Estimated cost |
| --- | ---: | ---: | ---: | ---: | ---: |
| GPT-6.3 Astra | 3 | 1,041,956 | 38,465,419 | 152,978 | $29.84 |
| GPT-6.2 Sol | 1 | 229,842 | 7,725,425 | 48,862 | $1.72 |
| **Total** | **4** | | | | **$31.56** |

The rates per million tokens for new input, cached input, and output were $8.00, $0.40, and $40.00 for Astra, and $2.00, $0.10, and $10.00 for Sol. [OpenAI Astra pricing](https://developers.openai.com/api/docs/models/gpt-6.3-astra#pricing) · [OpenAI Sol pricing](https://developers.openai.com/api/docs/models/gpt-6.2-sol#pricing)

The session logs show zero cache-write tokens and no requests above the 272,000-input-token threshold for long-context pricing. The figures estimate the charges the recorded usage would incur at Standard API rates. Actual charges depend on account billing.
