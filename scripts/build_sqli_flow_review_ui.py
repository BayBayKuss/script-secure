"""Build a self-contained browser UI for blinded SQLi flow-review JSONL."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path


def load_jsonl(path: Path) -> list[dict]:
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    refs = [row.get("review_ref") for row in rows]
    if not rows or any(not isinstance(ref, str) for ref in refs) or len(set(refs)) != len(refs):
        raise ValueError("review packet must contain unique, non-empty review_ref values")
    if any("expected" in row or "predicted" in row for row in rows):
        raise ValueError("review packet must not contain expected/predicted labels")
    return rows


def render(rows: list[dict], reviewer: str, packet_hash: str) -> str:
    payload = json.dumps(rows, ensure_ascii=False)
    payload = payload.replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    replacements = {
        "__DATA__": payload,
        "__REVIEWER__": json.dumps(reviewer),
        "__PACKET_HASH__": json.dumps(packet_hash),
    }
    return re.sub(r"__DATA__|__REVIEWER__|__PACKET_HASH__",
                  lambda match: replacements[match.group(0)], TEMPLATE)


TEMPLATE = r'''<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Blinded SQLi flow review</title>
<style>
:root{color-scheme:dark;--bg:#10151b;--panel:#19222c;--line:#344252;--muted:#a9b7c6;--accent:#69b7ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:#edf3f8;font:15px/1.5 system-ui,sans-serif}
header{position:sticky;top:0;z-index:2;background:#131b23;border-bottom:1px solid var(--line);padding:12px 18px;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
button,select,input{font:inherit;color:inherit;background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:7px 10px}button{cursor:pointer}button:hover{border-color:var(--accent)}
main{max-width:1200px;margin:18px auto;padding:0 14px;display:grid;gap:14px}section,.card{background:var(--panel);border:1px solid var(--line);border-radius:9px;padding:15px;min-width:0}
.layout{display:grid;grid-template-columns:1fr 1fr;gap:14px}.code{white-space:pre-wrap;overflow-wrap:anywhere;background:#0b1015;padding:12px;border-radius:6px;max-height:520px;overflow:auto;font:13px/1.5 ui-monospace,monospace}
.muted{color:var(--muted)}.row{display:flex;gap:9px;align-items:center;flex-wrap:wrap}.badge{border:1px solid var(--line);border-radius:99px;padding:2px 9px;color:#cde7ff}.context{margin-top:12px;padding-top:12px;border-top:1px solid var(--line)}
textarea{width:100%;min-height:66px;background:#0b1015;color:inherit;border:1px solid var(--line);border-radius:6px;padding:8px}label{display:block;margin:7px 0}.score input{width:5em}.example{border:1px solid var(--line);border-radius:7px;padding:11px;margin:10px 0}
@media(max-width:850px){.layout{grid-template-columns:1fr}header{position:static}}
</style>
<header>
 <strong>Blinded SQLi flow review</strong><span id="reviewer" class="badge"></span>
 <button id="prev">Previous</button><button id="next">Next</button>
 <label>Case <select id="case"></select></label>
 <button id="import">Import saved JSONL</button><input id="file" type="file" accept=".jsonl,.json,.txt" hidden>
 <button id="export">Download reviewed JSONL</button><span id="status" class="muted">Edits save in this browser; export a backup.</span>
</header>
<main>
 <section><div class="row"><b id="progress"></b><span class="muted">Assessment: safe / vulnerable / uncertain. Relevance: 0 unrelated, 1 same topic only, 2 useful related mechanism/control, 3 strong concrete match.</span></div></section>
 <div class="layout"><section><h2>Source code under review</h2><pre id="source" class="code"></pre><h3>Source → guard/transform → sink</h3><textarea id="flow" placeholder="Describe the external source, validation/branching, and SQL sink with line references."></textarea><label>Flow assessment <select id="assessment"><option value="">Choose…</option><option>safe</option><option>vulnerable</option><option>uncertain</option></select></label></section>
 <section><h2>Retrieved context</h2><div id="contexts"></div></section></div>
 <section><h2>Likely error or control types</h2><div id="taxonomy" class="row"></div><h3>Evidence / notes</h3><textarea id="notes" placeholder="Brief evidence for the assessment and relevance scores."></textarea></section>
</main>
<script>
const initial=__DATA__, reviewer=__REVIEWER__, packetHash=__PACKET_HASH__, storageKey='script-secure-sqli-flow-review-v1-'+reviewer+'-'+packetHash;
let state=initial;
try{const saved=localStorage.getItem(storageKey);if(saved){const prior=JSON.parse(saved);if(Array.isArray(prior)&&prior.length===state.length&&prior.every(x=>state.some(y=>y.review_ref===x.review_ref)))state=prior;}}catch(e){}
const $=id=>document.getElementById(id), tags=state[0]?.review_scale?.error_taxonomy||[];let index=0;
function node(tag,attrs={},text=''){const n=document.createElement(tag);for(const[k,v]of Object.entries(attrs))n.setAttribute(k,v);if(text)n.textContent=text;return n;}
function persist(){try{localStorage.setItem(storageKey,JSON.stringify(state));$('status').textContent='Saved locally at '+new Date().toLocaleTimeString();}catch(e){$('status').textContent='Local storage unavailable/full; download a JSONL backup.';}}
function updateReview(fn){fn(state[index].review);persist();draw();}
function draw(){const row=state[index],rev=row.review||{};$('case').value=String(index);$('source').textContent=row.code||'';$('assessment').value=rev.assessment||'';$('flow').value=rev.source_to_sink||'';$('notes').value=rev.notes||'';
 $('progress').textContent=`Case ${index+1}/${state.length} · ${state.filter(r=>r.review?.assessment&&r.review?.source_to_sink?.trim()&&r.review?.taxonomy?.length&&r.review?.context_scores?.length&&r.review.context_scores.every(s=>Number.isInteger(s.mechanism_relevance)&&s.mechanism_relevance>=0&&s.mechanism_relevance<=3)).length}/${state.length} complete`;
const contexts=$('contexts');contexts.replaceChildren();for(const ctx of row.retrieved_contexts||[]){const block=node('div',{class:'context'});block.append(node('h3',{},ctx.condition.replaceAll('_',' ')));for(let j=0;j<(ctx.examples||[]).length;j++){const ex=ctx.examples[j],score=(rev.context_scores||[]).find(s=>s.condition===ctx.condition&&s.example_index===j);const card=node('article',{class:'example'});card.append(node('h4',{},ex.title),node('div',{class:'row'},`${ex.cwe} · ${ex.language} · ${ex.example_kind}`),node('h5',{},`Retrieved ${ex.example_kind} code`),node('pre',{class:'code'},ex.code||''));if(ex.fixed_code)card.append(node('h5',{},'Secure counterpart'),node('pre',{class:'code'},ex.fixed_code));card.append(node('h5',{},'Explanation'),node('p',{},ex.explanation||''));const label=node('label',{},'Mechanism relevance 0–3');const input=node('input',{type:'number',min:'0',max:'3',step:'1'});input.value=score?.mechanism_relevance??'';input.onchange=()=>{if(score){score.mechanism_relevance=input.value===''?null:Number(input.value);persist();draw();}};label.append(input);card.append(label);const note=node('textarea',{placeholder:'Evidence for this retrieved example score'});note.value=score?.note||'';note.oninput=()=>{if(score){score.note=note.value;persist();}};card.append(note);block.append(card);}if(ctx.knowledge_titles?.length)block.append(node('p',{class:'muted'},'Knowledge: '+ctx.knowledge_titles.join('; ')));contexts.append(block);}
 const tax=$('taxonomy');tax.replaceChildren();for(const tag of tags){const label=node('label');const input=node('input',{type:'checkbox'});input.checked=(rev.taxonomy||[]).includes(tag);input.onchange=()=>updateReview(r=>{const chosen=new Set(r.taxonomy||[]);input.checked?chosen.add(tag):chosen.delete(tag);r.taxonomy=[...chosen];});label.append(input,document.createTextNode(' '+tag));tax.append(label);}
}
$('reviewer').textContent=reviewer;$('case').onchange=e=>{index=Number(e.target.value);draw()};$('assessment').onchange=e=>updateReview(r=>r.assessment=e.target.value);$('flow').oninput=e=>{state[index].review.source_to_sink=e.target.value;persist()};$('notes').oninput=e=>{state[index].review.notes=e.target.value;persist()};
$('prev').onclick=()=>{index=Math.max(0,index-1);draw()};$('next').onclick=()=>{index=Math.min(state.length-1,index+1);draw()};
$('export').onclick=()=>{const blob=new Blob([state.map(r=>JSON.stringify(r)).join('\n')+'\n'],{type:'application/x-ndjson'});const a=node('a',{href:URL.createObjectURL(blob),download:reviewer+'_sqli_flow_review.jsonl'});a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000)};
$('import').onclick=()=>$('file').click();$('file').onchange=async e=>{try{const rows=(await e.target.files[0].text()).split(/\r?\n/).filter(Boolean).map(JSON.parse);const byRef=new Map(rows.map(r=>[r.review_ref,r]));if(byRef.size!==state.length||state.some(r=>!byRef.has(r.review_ref)))throw Error('JSONL must contain the same review_ref values');for(const row of state)row.review=byRef.get(row.review_ref).review;persist();draw();$('status').textContent='Imported reviewer JSONL.';}catch(err){$('status').textContent='Import failed: '+err.message;}};
state.forEach((row,i)=>$('case').append(node('option',{value:String(i)},row.review_ref)));draw();
</script>
</html>'''


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path, help="one blinded reviewer JSONL packet")
    parser.add_argument("--output", required=True, type=Path, help="generated HTML path under ignored reports/")
    args = parser.parse_args()
    reviewer = args.input.stem
    packet_hash = hashlib.sha256(args.input.read_bytes()).hexdigest()[:16]
    rows = load_jsonl(args.input)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(render(rows, reviewer, packet_hash), encoding="utf-8")
    print(f"wrote local blinded review UI: {args.output}; contains source snippets, do not publish")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
