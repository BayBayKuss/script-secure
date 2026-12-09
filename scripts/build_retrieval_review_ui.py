"""Build a self-contained local HTML interface for code-level retrieval review.

The generated page embeds vulnerable query and candidate snippets. Keep it in
ignored reports/ and share it only with project reviewers.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


def load_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def render(rows: list[dict], previews: list[dict]) -> str:
    preview_by_id = {row["query_id"]: row for row in previews}
    for row in rows:
        if row["query_id"] not in preview_by_id:
            raise ValueError(f"missing code preview for query {row['query_id']}")
    packet = {"rows": rows, "previews": preview_by_id}
    packet_json = json.dumps(packet, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    packet_id = hashlib.sha256(packet_json.encode("utf-8")).hexdigest()
    payload = json.dumps({**packet, "packet_id": packet_id}, ensure_ascii=False)
    payload = payload.replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    return TEMPLATE.replace("__DATA__", payload)


TEMPLATE = r'''<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Local retrieval relevance review</title>
<style>
:root{color-scheme:dark;--bg:#10151b;--panel:#19222c;--line:#344252;--muted:#a9b7c6;--accent:#69b7ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:#edf3f8;font:15px/1.5 system-ui,sans-serif}
header{position:sticky;top:0;z-index:2;background:#131b23;border-bottom:1px solid var(--line);padding:12px 20px;display:flex;gap:12px;align-items:center;flex-wrap:wrap}
button,select,input{font:inherit;color:inherit;background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:7px 10px}
button{cursor:pointer}button:hover{border-color:var(--accent)}main{max-width:1300px;margin:20px auto;padding:0 16px;display:grid;gap:16px}
section,.candidate{background:var(--panel);border:1px solid var(--line);border-radius:9px;padding:16px;min-width:0}
.layout{display:grid;grid-template-columns:1fr 1fr;gap:14px}.code{white-space:pre-wrap;overflow-wrap:anywhere;background:#0b1015;padding:12px;border-radius:6px;max-height:480px;overflow:auto;font:13px/1.5 ui-monospace,monospace}
.muted{color:var(--muted)}.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.score{display:flex;gap:8px}.score button[aria-pressed=true]{background:#165b8f;border-color:var(--accent)}
.candidate-head{display:flex;justify-content:space-between;gap:12px;align-items:start}.badge{border:1px solid var(--line);border-radius:99px;padding:3px 9px;color:#cde7ff}
textarea{width:100%;min-height:66px;background:#0b1015;color:inherit;border:1px solid var(--line);border-radius:6px;padding:8px}
@media(max-width:850px){.layout{grid-template-columns:1fr}header{position:static}}
</style>
<header>
 <strong>Retrieval relevance review</strong>
 <label>Reviewer <select id="reviewer"><option value="reviewer_1">Reviewer 1</option><option value="reviewer_2">Reviewer 2</option></select></label>
 <button id="prev">Previous</button><button id="next">Next</button><button id="next-unrated">Next unrated</button>
 <label>Query <select id="query"></select></label>
 <label>Candidate <select id="candidate"></select></label>
 <button id="import">Import JSONL</button><input id="file" type="file" accept=".jsonl,.json,.txt" hidden>
 <button id="export">Download JSONL</button><span id="save-status" class="muted">Local changes save in this browser.</span>
</header>
<main>
 <section><div class="row"><span id="progress"></span><span class="muted">Scale: 0 unrelated; 1 same topic only; 2 relevant mechanism/control; 3 strong concrete match. Keys: 0–3 score, Y/N kind match, ←/→ navigate, U next unrated. Review independently on separate browsers/devices; import the other review only after both are complete.</span></div></section>
 <div class="layout">
  <section><h2>Query</h2><div id="query-meta" class="muted"></div><h3>Code</h3><pre id="query-code" class="code"></pre><h3>Expected flow</h3><pre id="query-flow" class="code"></pre></section>
  <article id="candidate-card" class="candidate"></article>
 </div>
</main>
<script>
const initial=__DATA__;
const key='script-secure-retrieval-review-v2:'+initial.packet_id;
let state=initial.rows;
function samePacket(prior){return Array.isArray(prior)&&prior.length===state.length&&prior.every((r,i)=>r.query_id===state[i].query_id&&Array.isArray(r.candidates)&&r.candidates.length===state[i].candidates.length&&r.candidates.every((c,j)=>c.candidate_id===state[i].candidates[j].candidate_id))}
try{let saved=localStorage.getItem(key);if(saved){const prior=JSON.parse(saved);if(samePacket(prior))state=prior;}else{saved=localStorage.getItem('script-secure-retrieval-review-v1');if(saved){const legacy=JSON.parse(saved);if(samePacket(legacy)){state=legacy;localStorage.setItem(key,JSON.stringify(state));}}}}catch(e){}
const preview=initial.previews;
const $=id=>document.getElementById(id);
let qi=0,ci=0;
function persist(){try{localStorage.setItem(key,JSON.stringify(state));$('save-status').textContent='Saved locally at '+new Date().toLocaleTimeString();}catch(e){$('save-status').textContent='Browser storage is full; download a backup JSONL.';}}
function el(tag,attrs={},text=''){const n=document.createElement(tag);for(const [k,v] of Object.entries(attrs)){if(k==='class')n.className=v;else n.setAttribute(k,v)}if(text)n.textContent=text;return n;}
function current(){return state[qi].candidates[ci]}
function selectedReview(){return current().reviews[$('reviewer').value]}
function makeScore(label,value,onChange){const wrap=el('div',{class:'score'});for(let n=0;n<=3;n++){const b=el('button',{type:'button','aria-pressed':String(value===n)},String(n));b.title=['Unrelated','Same topic only','Relevant mechanism/control','Strong concrete match'][n];b.onclick=()=>{onChange(n);persist();draw()};wrap.append(b)}return wrap;}
function draw(){
 const row=state[qi], q=preview[row.query_id], c=row.candidates[ci], rev=c.reviews[$('reviewer').value];
 $('query').value=String(qi);$('candidate').value=String(ci);
 $('query-meta').textContent=`${row.query_id} · ${row.query_language} · ${row.query_cwe} · expected ${row.expected_kind} · group ${row.query_flow.case_group_id||'unknown'} · source group ${row.query_flow.source_group_id||'unknown'}`;
 $('query-code').textContent=q.query_code||'';
 $('query-flow').textContent=JSON.stringify(row.query_flow,null,2);
 $('progress').textContent=`Query ${qi+1}/${state.length} · Candidate ${ci+1}/${row.candidates.length} · ${state.reduce((n,r)=>n+r.candidates.filter(x=>x.reviews[$('reviewer').value].mechanism_relevance!==null&&x.reviews[$('reviewer').value].kind_match!==null).length,0)}/${state.reduce((n,r)=>n+r.candidates.length,0)} rated by ${$('reviewer').value.replace('_',' ')}`;
 const card=$('candidate-card');card.replaceChildren();
 const head=el('div',{class:'candidate-head'}), title=el('div');title.append(el('h2',{},c.candidate_id),el('div',{class:'muted'},`${c.language} · ${c.framework||'framework unknown'} · ${c.cwe} · ${c.example_kind} · ${c.source}`));
 const ranks=el('div',{class:'row'});for(const [method,rank] of Object.entries(c.ranks))if(rank!==null)ranks.append(el('span',{class:'badge'},`${method} #${rank}`));head.append(title,ranks);card.append(head);
 card.append(el('h3',{},'Candidate code'),el('pre',{class:'code'},q.candidates.find(x=>x.id===c.candidate_id)?.code||''));
 const candidatePreview=q.candidates.find(x=>x.id===c.candidate_id);
 if(candidatePreview?.explanation)card.append(el('h3',{},'Explanation'),el('p',{},candidatePreview.explanation));
 if(candidatePreview?.fix)card.append(el('h3',{},'Fix'),el('pre',{class:'code'},candidatePreview.fix));
 card.append(el('h3',{},'Mechanism relevance (0–3)'));
 card.append(makeScore('Relevance',rev.mechanism_relevance,n=>rev.mechanism_relevance=n));
 card.append(el('h3',{},'Candidate kind matches expected safe/vulnerable kind?'));
 const kind=el('div',{class:'score'});for(const [v,label] of [[true,'Yes'],[false,'No']]){const b=el('button',{type:'button','aria-pressed':String(rev.kind_match===v)},label);b.onclick=()=>{rev.kind_match=v;persist();draw()};kind.append(b)}card.append(kind);
 const note=el('textarea',{placeholder:'Reviewer note: source/sink, control, or reason for score'});note.value=rev.note||'';note.oninput=()=>{rev.note=note.value;persist()};card.append(el('h3',{},'Reviewer note'),note);
 card.append(el('hr'),el('h3',{},'Adjudicated result (fill only after both independent reviews)'));
 const finalScore=el('select');finalScore.append(el('option',{value:''},'Select final relevance'));for(let n=0;n<=3;n++)finalScore.append(el('option',{value:String(n)},String(n)));finalScore.value=c.adjudicated_mechanism_relevance===null?'':String(c.adjudicated_mechanism_relevance);finalScore.onchange=()=>{c.adjudicated_mechanism_relevance=finalScore.value===''?null:Number(finalScore.value);persist()};card.append(finalScore);
 const finalKind=el('select');finalKind.append(el('option',{value:''},'Select final kind match'),el('option',{value:'true'},'Yes'),el('option',{value:'false'},'No'));finalKind.value=c.adjudicated_kind_match===null?'':String(c.adjudicated_kind_match);finalKind.onchange=()=>{c.adjudicated_kind_match=finalKind.value===''?null:finalKind.value==='true';persist()};card.append(finalKind);
 const adjudication=el('textarea',{placeholder:'Adjudication note / disagreement resolution'});adjudication.value=c.reviewer_note||'';adjudication.oninput=()=>{c.reviewer_note=adjudication.value;persist()};card.append(adjudication);
}
function rebuild(){const qsel=$('query');qsel.replaceChildren();state.forEach((r,i)=>qsel.append(el('option',{value:String(i)},`${r.query_cwe} · ${r.query_language} · ${r.expected_kind} · ${r.query_id.split(':').slice(-1)[0]}`)));const csel=$('candidate');csel.replaceChildren();state[qi].candidates.forEach((c,i)=>csel.append(el('option',{value:String(i)},`${c.candidate_id} · D${c.ranks.dense??'-'} B${c.ranks.bm25??'-'} H${c.ranks.hybrid_bm25_4x??'-'}`)));draw()}
$('query').onchange=e=>{qi=Number(e.target.value);ci=0;rebuild()};$('candidate').onchange=e=>{ci=Number(e.target.value);draw()};$('reviewer').onchange=draw;
function move(delta){let flat=state.slice(0,qi).reduce((n,r)=>n+r.candidates.length,ci);const total=state.reduce((n,r)=>n+r.candidates.length,0);flat=(flat+delta+total)%total;for(let i=0;i<state.length;i++){if(flat<state[i].candidates.length){qi=i;ci=flat;break}flat-=state[i].candidates.length}rebuild()}
function nextUnrated(){const reviewer=$('reviewer').value,total=state.reduce((n,r)=>n+r.candidates.length,0);let start=state.slice(0,qi).reduce((n,r)=>n+r.candidates.length,ci);for(let offset=0;offset<total;offset++){const flat=(start+offset)%total;let index=flat,found=false;for(let i=0;i<state.length;i++){if(index<state[i].candidates.length){const review=state[i].candidates[index].reviews[reviewer];if(review.mechanism_relevance===null||typeof review.kind_match!=='boolean'){qi=i;ci=index;found=true}break}index-=state[i].candidates.length}if(found){rebuild();return}}$('save-status').textContent='All candidates are rated for '+reviewer.replace('_',' ')+'.'}
$('prev').onclick=()=>move(-1);$('next').onclick=()=>move(1);$('next-unrated').onclick=nextUnrated;
document.addEventListener('keydown',e=>{if(e.target.matches('input,textarea,select,[contenteditable="true"]'))return;if(e.key>='0'&&e.key<='3'){selectedReview().mechanism_relevance=Number(e.key);persist();draw()}else if(e.key.toLowerCase()==='y'||e.key.toLowerCase()==='n'){selectedReview().kind_match=e.key.toLowerCase()==='y';persist();draw()}else if(e.key==='ArrowRight')move(1);else if(e.key==='ArrowLeft')move(-1);else if(e.key.toLowerCase()==='u')nextUnrated()});
$('export').onclick=()=>{const blob=new Blob([state.map(r=>JSON.stringify(r)).join('\n')+'\n'],{type:'application/x-ndjson'});const a=el('a',{href:URL.createObjectURL(blob),download:'retrieval_judgements_reviewed.jsonl'});a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000)};
 $('import').onclick=()=>$('file').click();$('file').onchange=async e=>{const file=e.target.files[0];if(!file)return;try{const incoming=(await file.text()).split(/\r?\n/).filter(Boolean).map(JSON.parse);if(incoming.length!==state.length)throw new Error('Different query packet; import rejected.');const byId=new Map(incoming.map(r=>[r.query_id,r]));if(byId.size!==state.length||state.some(r=>!byId.has(r.query_id)))throw new Error('Query IDs do not match this review packet.');for(const row of state){const other=byId.get(row.query_id);if(!Array.isArray(other.candidates))throw new Error('Candidate list missing.');const candidates=new Map(other.candidates.map(c=>[c.candidate_id,c]));if(candidates.size!==row.candidates.length||row.candidates.some(c=>!candidates.has(c.candidate_id)))throw new Error('Candidate IDs do not match this review packet.');for(const c of row.candidates){const match=candidates.get(c.candidate_id);for(const reviewer of ['reviewer_1','reviewer_2']){const incomingReview=match.reviews?.[reviewer];if(!incomingReview)continue;const current=c.reviews[reviewer];if(incomingReview.mechanism_relevance!==null&&incomingReview.mechanism_relevance!==undefined)current.mechanism_relevance=incomingReview.mechanism_relevance;if(typeof incomingReview.kind_match==='boolean')current.kind_match=incomingReview.kind_match;if(incomingReview.note)current.note=incomingReview.note}if(match.adjudicated_mechanism_relevance!==null&&match.adjudicated_mechanism_relevance!==undefined)c.adjudicated_mechanism_relevance=match.adjudicated_mechanism_relevance;if(typeof match.adjudicated_kind_match==='boolean')c.adjudicated_kind_match=match.adjudicated_kind_match;if(match.reviewer_note)c.reviewer_note=match.reviewer_note}}persist();rebuild();$('save-status').textContent='Imported and merged review JSONL; blank fields did not replace existing ratings.'}catch(err){$('save-status').textContent='Import failed: '+err.message}finally{$('file').value=''}};
rebuild();
</script>
</html>'''


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sheet", default="reports/retrieval_judgements_dev_sheet.jsonl")
    parser.add_argument("--previews", default="reports/retrieval_judgements_dev_candidates.jsonl")
    parser.add_argument("--output", default="reports/retrieval_review.html")
    args = parser.parse_args()
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(render(load_jsonl(Path(args.sheet)), load_jsonl(Path(args.previews))), encoding="utf-8")
    print(f"wrote local review page: {output}; contains source code snippets, do not publish")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
