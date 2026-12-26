# Can an agent solve real investigations?

Five tasks with known answers, on a small game ([`quest.c`](../../tests/real/quest.c)) whose memory moves at every start. The agent gets the tools of `ceserver-mcp`, plus `play` to act in the game, `restart_program` and `submit`.

| Task | What it takes |
| --- | --- |
| `health` | find a value that goes down on demand |
| `gold_path` | find a pointer path that still works after two more restarts |
| `structure` | work out five fields of an object |
| `culprit` | find which functions change two values |
| `update` | find a variable again in a new build, without its name |

**No language model has been measured yet.** The results below come from `scripted`, a fixed script that knows the way. They show that the tasks can be solved with the tools alone, and how little text that takes, on 25 December 2026:

| Task | Solved | Calls | Characters read | Time |
| --- | --- | --- | --- | --- |
| health | yes | 6 | 949 | 0.8 s |
| gold_path | yes | 25 | 4,687 | 5.3 s |
| structure | yes | 6 | 1,391 | 0.1 s |
| culprit | yes | 13 | 4,120 | 1.6 s |
| update | yes | 9 | 1,965 | 3.5 s |

To measure a real agent, print the tasks, connect one to the agent, and give it the text of the task:

```bash
python benchmarks/agent/arena.py list
claude mcp add quest -- python benchmarks/agent/arena.py serve health
```

The verdict goes to `results.jsonl` when the agent disconnects. `CESERVER_DIR` must be set, see [Tests](../../docs/en/testing.md).
