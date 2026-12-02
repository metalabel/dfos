/*

  CONTENT VIEW — chain + document bytes, two beats

  The chain commits to a HASH, not the bytes. The bytes live on the content
  plane and may be gated — the honest states (public / gated / not
  materialized) are all first-class renders, never faked. When bytes ARE
  public, they are re-encoded canonically and re-hashed here, and the result
  is compared to the CID committed on the verified chain.

*/

import {
  divergenceErrorFrom,
  type DivergenceError,
  type Resolved,
  type ResolvedContent,
} from '@metalabel/dfos-client';
import { dagCborCanonicalEncode } from '@metalabel/dfos-protocol/crypto';
import { useEffect, useState } from 'preact/hooks';
import { Check, Checks } from '../components/checks';
import { Credits, documentCredits } from '../components/credits';
import { DivergedPanel } from '../components/diverged';
import { IndexPanel } from '../components/index-view';
import { JsonView } from '../components/json-view';
import { MediaPanel } from '../components/media';
import { OpTable } from '../components/op-table';
import { ProvenanceLine } from '../components/provenance';
import {
  ClientPager,
  CredLink,
  CredStatus,
  DidLink,
  OpLink,
  Panel,
  Pill,
  Related,
  Term,
  TruncId,
} from '../components/ui';
import { getClient } from '../lib/client';
import { grantsForChain, grantsFromIndex, type GrantSummary } from '../lib/credentials';
import { getDb } from '../lib/db-instance';
import { contentTitle, documentName } from '../lib/doc-label';
import { fmtUnixDate, short } from '../lib/format';
import { GLOSSARY } from '../lib/glossary';
import { isIndexDocument } from '../lib/index-fold';
import { indexCredSource, useIndexCapable } from '../lib/index-light';
import { projectedTitle, useIndexContentRow } from '../lib/index-point';
import {
  EMPTY_KEY_DIRECTORY,
  keyDirectoryOf,
  roleKeys,
  type KeyDirectory,
} from '../lib/key-identity';
import { parseMediaObject } from '../lib/media';
import { toOpRows, type OpRow } from '../lib/op-rows';
import { useClientPager } from '../lib/paging';
import { fetchBlobRaw, fetchClaim, type BlobResult, type ClaimResult } from '../lib/relay-raw';
import { getRelays } from '../lib/relays';
import {
  emptyRevocations,
  fetchCredentialRevocations,
  localRevocations,
  mergeRevocations,
  revocationStatus,
  type RevocationView,
} from '../lib/revocations';
import { currentDbGeneration, jitIndexChain } from '../lib/sync-store';
import { NotFound } from './not-found';

/** Ceiling on the offline credential scan behind the access-grants panel. The
 *  live relay index is the unbounded-corpus answer; this lane exists for a relay
 *  that serves no index, where the local fold is all there is. */
const LOCAL_CREDENTIAL_SCAN = 5000;

/** Ceiling on the offline revocation fold. Revocations are the rarest primitive,
 *  and this lane only ever ADDS positives — it never licenses "active" — so the
 *  ceiling can only cost a red chip we'd have shown, never paint a false green. */
const LOCAL_REVOCATION_SCAN = 5000;

interface DocState {
  blob: BlobResult;
  /** re-derived CID of the served bytes (JSON → canonical dag-cbor → CID) */
  derivedCid?: string;
  parsed?: unknown;
  pretty?: string;
  binary?: boolean;
}

export const Content = (props: { id: string }) => {
  const indexed = useIndexCapable();
  // the index's POINT LOOKUP for this exact chain — one request that names what
  // the chain calls itself, landing well before the document bytes do. It is a
  // relay projection over held bytes, so it renders amber and grounds nothing:
  // the document panel below re-hashes the real bytes and is the actual answer.
  // It is a PRELUDE, not a resting place — `title` below hands the row to the
  // fold the moment those bytes are trusted, and the projection is retired even
  // when the fold's answer is "this document names itself nothing".
  const indexRow = useIndexContentRow(props.id, indexed === true);
  const projectedName = projectedTitle(indexRow);
  const [claim, setClaim] = useState<ClaimResult | null>(null);
  const [resolved, setResolved] = useState<Resolved<ResolvedContent> | null>(null);
  const [rows, setRows] = useState<OpRow[]>([]);
  const [doc, setDoc] = useState<DocState | null>(null);
  // the CREATOR's key set — the one identity document this page ever holds, and
  // therefore the only kid it can resolve to a public key. An op signed by a
  // delegated key from some other chain keeps its kid in the history table, which
  // is the true statement about what was read (lib/key-identity.ts).
  const [creatorKeys, setCreatorKeys] = useState<KeyDirectory>(EMPTY_KEY_DIRECTORY);
  const [grants, setGrants] = useState<GrantSummary[] | null>(null);
  // related grants off the relay's /index/v0/credentials?resource=chain:<id> — the
  // always-fresh, no-sync path (a superset: exact chain:<id> ∪ chain:* wildcards).
  const [grantsIndex, setGrantsIndex] = useState<GrantSummary[] | null>(null);
  // the relay advertises index but /index/v0/credentials errored (e.g. a relay that
  // predates the route): capability.index does NOT imply this sub-route exists, so on
  // error we fall back to the local fold rather than showing a false-empty panel.
  const [grantsIndexErr, setGrantsIndexErr] = useState(false);
  // three-state revocation verdict for the grants shown (see lib/revocations.ts):
  // the relay sweep unioned with whatever the local fold already holds.
  const [revoked, setRevoked] = useState<RevocationView>(emptyRevocations);
  // positives from the synced revocation ops — an offline source that can only
  // ever ADD a revocation, never license "active"
  const [localRevoked, setLocalRevoked] = useState<RevocationView>(emptyRevocations);
  const [error, setError] = useState('');
  // The failure with its own way out. It can name the CREATOR's identity chain
  // rather than this content chain — resolving a content chain resolves the
  // identity that signed it — so the panel discards whichever chain diverged,
  // read off the error rather than assumed from the page (components/diverged.tsx).
  const [diverged, setDiverged] = useState<DivergenceError | null>(null);
  // bumped by the discard; dropping the pin is only half the escape hatch
  const [reverify, setReverify] = useState(0);

  useEffect(() => {
    let dead = false;
    setClaim(null);
    setResolved(null);
    setRows([]);
    setDoc(null);
    setCreatorKeys(EMPTY_KEY_DIRECTORY);
    setGrants(null);
    setRevoked(emptyRevocations());
    setError('');
    setDiverged(null);
    const relays = getRelays();
    const client = getClient();

    // related grants, offline lane — the synced credential ops naming this chain.
    // This is the FALLBACK: an index-capable relay answers the same question
    // fresh via /index/v0/credentials?resource= (the effect below). The scan is
    // bounded at LOCAL_CREDENTIAL_SCAN rows so a large synced corpus can't turn
    // a detail page into a whole-partition read; the index lane, not a bigger
    // number, is the answer for a corpus past that.
    // The same pass folds the local REVOCATION ops. That fold is not a fallback
    // that the relay sweep replaces — it is a second SOURCE OF POSITIVES that is
    // always unioned in, so a revocation this tab already holds still turns the
    // chip red when every relay is unreachable or predates /revocations/v1.
    void getDb()
      .then(async (db) => ({
        credentials: await db.opsOfKind('credential', LOCAL_CREDENTIAL_SCAN),
        revocations: await db.opsOfKind('revocation', LOCAL_REVOCATION_SCAN),
      }))
      .then(({ credentials, revocations }) => {
        if (dead) return;
        setGrants(grantsForChain(credentials, props.id));
        setLocalRevoked(localRevocations(revocations));
      })
      .catch(() => {
        if (!dead) setGrants([]);
      });

    void fetchClaim('content', props.id, relays).then((c) => {
      if (!dead) setClaim(c);
    });

    // the local index as it stands BEFORE the fold: a reset can land while these
    // round trips are out, and a JIT write that resolves after it would repopulate
    // a store the user just cleared (lib/sync-store.ts, the wipe generation)
    const generation = currentDbGeneration();
    void (async () => {
      try {
        const [res, log] = await Promise.all([
          client.content(props.id),
          client.log('content', props.id),
        ]);
        if (dead) return;
        setResolved(res);
        setRows(toOpRows(log.value));
        // JIT: land the content chain in the local index…
        void jitIndexChain(props.id, 'content-op', log.value, generation);
        // …and pull the creator's identity (its keys/services) into the index
        // too, so navigating a chain fills in the actors around it
        const creator = res.value.chain.creatorDID;
        if (creator) {
          void client
            .log('identity', creator)
            .then((idLog) => {
              if (!dead) void jitIndexChain(creator, 'identity-op', idLog.value, generation);
            })
            .catch(() => {
              // best-effort prefetch — the creator link still resolves on click
            });
          // …and fold the creator's chain for its EFFECTIVE KEY SET, so the
          // operation history can name the key that signed each op. The key set
          // comes from the VERIFIED identity, never a relay's assertion of one.
          // Effective, not declared: a content op is signed by an assert key of
          // another chain, and a key that chain named without a key proof holds
          // no role and speaks for nobody — such a kid stays a kid.
          void client
            .identity(creator)
            .then((idRes) => {
              if (!dead) setCreatorKeys(keyDirectoryOf(creator, roleKeys(idRes.value)));
            })
            .catch(() => {
              // the creator's chain did not resolve here — every op keeps its kid
            });
        }
      } catch (e) {
        if (dead) return;
        // wrapped once by the fan-out, twice when the creator's chain is the one
        // that diverged — the client's own reader unwraps it either way
        setDiverged(divergenceErrorFrom(e) ?? null);
        setError(e instanceof Error ? e.message : String(e));
      }
    })();

    void (async () => {
      const blob = await fetchBlobRaw(props.id, relays);
      if (dead) return;
      if (!blob.bytes) {
        setDoc({ blob });
        return;
      }
      const text = new TextDecoder('utf-8', { fatal: false }).decode(blob.bytes);
      try {
        const parsed: unknown = JSON.parse(text);
        const encoded = await dagCborCanonicalEncode(parsed as Record<string, unknown>);
        if (dead) return;
        setDoc({
          blob,
          derivedCid: encoded.cid.toString(),
          parsed,
        });
      } catch {
        const printable = /^[\x09\x0a\x0d\x20-\x7e]*$/.test(text);
        if (!dead) setDoc(printable ? { blob, pretty: text } : { blob, binary: true });
      }
    })();

    return () => {
      dead = true;
    };
    // `reverify` is the discard's other half: a dropped pin only becomes a
    // resolved page once this lane runs again against a cold cache
  }, [props.id, reverify]);

  // separate index lane: the credentials-by-resource reverse lookup only exists on
  // an index-capable relay, so it keys on [id, indexed] and stands apart from the
  // local-scan grants above (relay-asserted candidates, folded on open).
  useEffect(() => {
    let dead = false;
    setGrantsIndex(null);
    setGrantsIndexErr(false);
    if (indexed !== true) return;
    void getClient()
      .indexCredentials({ resource: `chain:${props.id}`, limit: 200 })
      .then((p) => {
        if (!dead) setGrantsIndex(grantsFromIndex(p.credentials, props.id));
      })
      .catch(() => {
        // index-capable relay, but this route errored — fall back to the local fold
        if (!dead) setGrantsIndexErr(true);
      });
    return () => {
      dead = true;
    };
  }, [props.id, indexed]);

  // revocation status for the grants actually rendered — each credential swept
  // across the WHOLE relay set via /revocations/v1, always fresh and no-sync,
  // replacing what used to be a scan of the entire local revocation partition.
  // A credential no relay answered for comes back UNKNOWN (amber), never a
  // silent green: absence of an answer is not absence of a revocation.
  const grantList = [...(grantsIndex ?? []), ...(grants ?? [])];
  const grantCids = grantList.map((g) => g.cid);
  const grantKey = grantCids.join(',');
  useEffect(() => {
    let dead = false;
    if (grantCids.length === 0) return;
    // issuer-scoped where the token names one, so a stranger's revocation of
    // the same CID cannot stand in for the issuer's
    const issuers = new Map(grantList.filter((g) => g.iss).map((g) => [g.cid, g.iss]));
    void fetchCredentialRevocations(grantCids, getRelays(), issuers).then((view) => {
      if (!dead) setRevoked(view);
    });
    return () => {
      dead = true;
    };
    // grantKey is the stable identity of grantCids
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [grantKey]);

  if (claim && !claim.body && error) {
    return <NotFound kind="content" id={props.id} claim={claim} />;
  }

  // an answer the client would not vouch for (`trust.ok: false`: authority
  // unchecked, offline) is not a verified chain; the page reads as unverified
  const vouched = resolved?.trust.ok === true;
  const chain = vouched ? resolved?.value.chain : undefined;
  const claimHead =
    typeof claim?.body?.['headCID'] === 'string' ? (claim.body['headCID'] as string) : '';
  const claimGenesis =
    typeof claim?.body?.['genesisCID'] === 'string' ? (claim.body['genesisCID'] as string) : '';
  const claimState = (claim?.body?.['state'] ?? {}) as {
    creatorDID?: string;
    length?: number;
    isDeleted?: boolean;
    currentDocumentCID?: string | null;
  };

  const creatorDID = chain?.creatorDID ?? claimState.creatorDID ?? '';
  const docCid = chain ? chain.currentDocumentCID : (claimState.currentDocumentCID ?? null);
  const isDeleted = chain?.isDeleted ?? claimState.isDeleted ?? false;
  const headMatch = !!chain && (!claimHead || chain.headCID === claimHead);
  const revAxis = resolved?.trust.unverifiable?.includes('revocation') ?? false;
  // access grants come from the live index only when the relay is index-capable AND
  // the credentials route answered; otherwise the local fold (which always exists).
  const grantsFromRelayIndex = indexCredSource(indexed, grantsIndexErr);

  // a divergence is its own verdict, not a shade of "failed": nothing is
  // unproven, two proved histories disagree — and it is the one bad state with
  // an action attached, so it says which state it is
  const pill = diverged
    ? { state: 'bad' as const, text: 'chain pin diverged' }
    : error
      ? { state: 'bad' as const, text: 'verification failed' }
      : !resolved
        ? { state: 'pending' as const, text: 'verifying locally…' }
        : !vouched
          ? { state: 'warn' as const, text: 'not verified · authority unchecked' }
          : headMatch
            ? { state: 'ok' as const, text: 'verified locally' }
            : { state: 'warn' as const, text: 'verified · tip drift' };
  // Credits read THIS doc's bytes, so surface them only once the served bytes have
  // been re-hashed to the committed document CID AND the chain verified — the same
  // gate the avatar path uses (see SchemaPanels). Otherwise a relay could dress up
  // arbitrary bytes as attribution, and a claimed badge on bytes that were never
  // committed is worse than showing no credits at all.
  //
  // THE NULL HERE MEANS "NO ANSWER YET", AND ONLY THAT. Once the gate holds, the
  // fold always yields a list — empty when this document credits nobody, which is
  // a verdict the panel uses to retire the relay's projection rather than a gap it
  // could fill. `derivedCid` is only ever set on the JSON-parse path, so a trusted
  // doc always has `parsed` and the extraction is total.
  const docBytesTrusted = !!chain && !!doc?.derivedCid && doc.derivedCid === docCid;
  const credits = docBytesTrusted ? documentCredits(doc?.parsed) : null;
  // THE SAME ORDERING, APPLIED TO THE CHAIN'S NAME. Until the bytes are trusted
  // the relay's point-lookup projection stands in, amber and labelled
  // relay-asserted; the moment they are, the document's OWN title/name replaces
  // it in plain ink — and a trusted document that names itself nothing retires
  // the projection rather than letting a relay-asserted title outlive the bytes
  // that contradict it. See `contentTitle` for the rule.
  const title = contentTitle(docBytesTrusted ? documentName(doc?.parsed) : null, projectedName);

  return (
    <>
      <Panel
        title={
          <>
            content chain <Pill state={pill.state}>{pill.text}</Pill>
          </>
        }
        orient={
          <>
            A <Term word="content chain" def={GLOSSARY['chain'] ?? ''} /> — a signed history of
            document-hash commitments owned by a creator DID.{' '}
            <b>It commits to a hash, not the bytes.</b>
          </>
        }
      >
        <div class="kv">
          <div class="k">contentId</div>
          <div class="v">
            <TruncId value={props.id} head={31} tail={0} />
          </div>
          {title.tier !== 'none' ? (
            <>
              <div class="k">
                title{' '}
                <span class="lbl">{title.tier === 'verified' ? 'verified' : 'relay-asserted'}</span>
              </div>
              <div class="v">
                {title.tier === 'verified' ? title.text : <span class="attr">{title.text}</span>}
              </div>
            </>
          ) : null}
          <div class="k">creator</div>
          <div class="v">{creatorDID ? <DidLink did={creatorDID} full /> : '…'}</div>
          <div class="k">ops</div>
          <div class="v">{chain?.length ?? claimState.length ?? '…'}</div>
          <div class="k">genesis</div>
          <div class="v">
            {chain?.genesisCID ? (
              <OpLink cid={chain.genesisCID} />
            ) : claimGenesis ? (
              <OpLink cid={claimGenesis} />
            ) : (
              '…'
            )}
          </div>
          <div class="k">
            head <span class="lbl">{chain ? 'verified fold' : 'relay-asserted'}</span>
          </div>
          <div class="v">
            {chain?.headCID ? (
              <OpLink cid={chain.headCID} />
            ) : claimHead ? (
              <OpLink cid={claimHead} />
            ) : (
              '…'
            )}
          </div>
          <div class="k">
            document CID <span class="lbl">committed on-chain</span>
          </div>
          <div class="v">
            {docCid ? <TruncId value={docCid} /> : <span class="muted">null (cleared)</span>}
          </div>
          <div class="k">status</div>
          <div class="v">{isDeleted ? <span class="err">deleted</span> : 'active'}</div>
        </div>
        {resolved ? <ProvenanceLine provenance={resolved.provenance} /> : null}
      </Panel>

      {diverged ? (
        <DivergedPanel err={diverged} onDiscarded={() => setReverify((n) => n + 1)} />
      ) : (
        <Panel title="verification" right={<span class="lbl">re-run in your browser</span>}>
          <Checks>
            {error ? (
              <Check state="bad" note={error}>
                verification failed
              </Check>
            ) : !resolved ? (
              <Check state="pend">resolving creator identity + folding chain…</Check>
            ) : !vouched ? (
              <Check
                state="warn"
                note="the cached chain could not have its credential authority re-asked"
              >
                not verified here
              </Check>
            ) : (
              <>
                <Check state="ok" note={short(creatorDID)}>
                  creator identity verified locally
                </Check>
                <Check state="ok" note="signatures, CIDs, and linkage recomputed here">
                  {rows.length} content op(s) re-verified
                </Check>
                {claimHead ? (
                  <Check
                    state={headMatch ? 'ok' : 'warn'}
                    note={
                      headMatch
                        ? undefined
                        : `local ${short(chain?.headCID)} vs relay ${short(claimHead)}`
                    }
                  >
                    {headMatch
                      ? 'local tip == relay-asserted tip'
                      : 'local tip differs from relay-asserted tip'}
                  </Check>
                ) : null}
                {revAxis ? (
                  <Check
                    state="warn"
                    note="this chain contains delegated ops; non-revocation of the authorizing credential is not provable"
                  >
                    revocation status unverifiable
                  </Check>
                ) : null}
              </>
            )}
          </Checks>
        </Panel>
      )}

      <SchemaPanels
        contentId={props.id}
        doc={doc}
        rows={rows}
        committedCid={docCid}
        verified={!!chain}
      />

      <DocPanel doc={doc} committedCid={docCid} verified={!!chain} />

      {/* one panel, two tiers: the relay's projection of this document's credits
          renders immediately, amber, and this fold replaces it the moment
          `credits` is non-null. Renders nothing when neither tier has rows. */}
      <Credits contentId={props.id} entries={credits} indexed={indexed} />

      <GrantsPanel
        grants={grantsFromRelayIndex ? grantsIndex : grants}
        revoked={mergeRevocations(revoked, localRevoked)}
        publicBytes={!!doc?.blob.bytes}
        gated={!!doc?.blob.gated}
        indexed={grantsFromRelayIndex}
      />

      <Panel
        title="operation history"
        right={
          <span class="lbl">
            newest first · <Term word="signer keys" def={GLOSSARY['keyIdentity'] ?? ''} /> ·
            verified fold
          </span>
        }
      >
        {rows.length === 0 ? (
          <span class="muted">{error ? <span class="err">{error}</span> : 'loading…'}</span>
        ) : (
          <OpTable rows={rows} headCid={chain?.headCID ?? claimHead} dir={creatorKeys} />
        )}
      </Panel>

      <Related
        rows={[
          {
            k: 'attributed identity',
            v: creatorDID ? <DidLink did={creatorDID} full /> : null,
          },
          {
            k: 'genesis op',
            v: chain?.genesisCID ? (
              <OpLink cid={chain.genesisCID} />
            ) : claimGenesis ? (
              <OpLink cid={claimGenesis} />
            ) : null,
          },
          {
            k: 'head op',
            v: chain?.headCID ? <OpLink cid={chain.headCID} /> : null,
          },
        ]}
      />
    </>
  );
};

/** Schema-aware extras: index chains get the fold, profile avatars get media. */
const SchemaPanels = (props: {
  contentId: string;
  doc: DocState | null;
  rows: OpRow[];
  committedCid: string | null;
  verified: boolean;
}) => {
  const parsed = props.doc?.parsed;
  if (parsed === undefined || props.rows.length === 0) return null;

  // The index fold fetches + integrity-checks each op's document itself, so it
  // is safe to run from the chain alone (it does not trust props.doc bytes).
  if (isIndexDocument(parsed)) {
    return <IndexPanel contentId={props.contentId} rows={props.rows} />;
  }

  // The avatar path reads THIS doc's bytes. Only surface it once the served
  // bytes have been re-hashed to the committed document CID AND the chain
  // verified — otherwise a relay could dress up arbitrary bytes as the profile.
  const bytesTrusted =
    props.verified && !!props.doc?.derivedCid && props.doc.derivedCid === props.committedCid;
  const rec =
    typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  if (
    bytesTrusted &&
    rec &&
    rec['$schema'] === 'https://schemas.dfos.com/profile/v1' &&
    rec['avatar']
  ) {
    const media = parseMediaObject(rec['avatar']);
    if (media) return <MediaPanel title="avatar" media={media} />;
  }
  return null;
};

/**
 * Related grants — the public-read (and any scoped) credentials the local index
 * holds that name this chain as a resource. Relay-asserted until opened; the
 * credential view verifies the signature + that the delegation roots at the
 * creator. Only rendered when there's something to say (grants found, or the
 * bytes are publicly served / gated).
 */
const GrantsPanel = (props: {
  grants: GrantSummary[] | null;
  revoked: RevocationView;
  publicBytes: boolean;
  gated: boolean;
  /** true when grants came from the live relay index (amber, superset incl. chain:*
   *  wildcards) rather than the local synced scan (exact chain:<id> only). */
  indexed?: boolean;
}) => {
  const { grants } = props;
  const page = useClientPager(grants ?? []);
  const has = grants && grants.length > 0;
  // nothing to surface: no grants in the index and byte state is unknown/private
  if (!has && !props.publicBytes && !props.gated) return null;

  return (
    <Panel
      title="access"
      right={
        <span class="lbl">
          <Term word="public-read grant" def={GLOSSARY['standingGrant'] ?? ''} />
        </span>
      }
    >
      {has ? (
        <>
          <table>
            <thead>
              <tr>
                <th>credential</th>
                <th>status</th>
                <th>audience</th>
                <th>grants</th>
                <th>expires</th>
              </tr>
            </thead>
            <tbody>
              {page.rows.map((g) => (
                <tr key={g.cid}>
                  <td>
                    <CredLink cid={g.cid} />
                  </td>
                  <td>
                    <CredStatus
                      status={revocationStatus(props.revoked, g.cid)}
                      revokedByOp={props.revoked.revoked.get(g.cid)}
                    />
                  </td>
                  <td>
                    {g.isPublic ? (
                      <span class="k-role">public · anyone</span>
                    ) : (
                      <DidLink did={g.aud} />
                    )}
                  </td>
                  <td class="muted">
                    {g.actions.join(', ')} · {g.wildcard ? 'any-chain (chain:*)' : 'this chain'}
                  </td>
                  <td class="muted">{g.exp ? fmtUnixDate(g.exp) : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <ClientPager page={page} noun="grants" />
          <div class="ck-note" style={{ marginTop: '8px' }}>
            {props.indexed ? (
              <>
                Relay-asserted index candidates — a standing <code>read</code> grant with audience{' '}
                <code>*</code> is what makes the document bytes anonymously servable. This is a
                superset: <b>any-chain (chain:*)</b> rows may not root at this chain's creator until
                folded. Open a credential to verify its signature and that it roots at this chain's
                creator.
              </>
            ) : (
              <>
                From the local index — a standing <code>read</code> grant with audience{' '}
                <code>*</code> is what makes the document bytes anonymously servable. Open a
                credential to verify its signature and that it roots at this chain's creator.
              </>
            )}
          </div>
        </>
      ) : props.publicBytes ? (
        props.indexed ? (
          <div class="ck-note">
            The bytes are served publicly (an anonymous read succeeded), so a standing public-read
            grant exists on the relay — the index surfaced no matching credential here (it may be
            served via a non-credential path, or the relay's index lags its content plane).
          </div>
        ) : (
          <div class="ck-note">
            The bytes are served publicly (an anonymous read succeeded), so a standing public-read
            grant exists on the relay — but it isn't in your local index yet.{' '}
            <b>Sync the full log</b> to surface the credential here.
          </div>
        )
      ) : (
        <div class="ck-note">
          No public-read grant{' '}
          {props.indexed ? 'surfaced by the relay index' : 'in your local index'}. The document
          bytes are gated — reads need an identity proof, plus a credential unless you are the
          creator.
        </div>
      )}
    </Panel>
  );
};

const DocPanel = (props: {
  doc: DocState | null;
  committedCid: string | null;
  verified: boolean;
}) => {
  const { doc, committedCid } = props;
  return (
    <Panel
      title="document bytes"
      right={
        <span class="lbl">
          <Term word="content plane" def={GLOSSARY['planes'] ?? ''} />
        </span>
      }
    >
      {!doc ? (
        <span class="muted">checking…</span>
      ) : doc.blob.bytes ? (
        <>
          <Pill state="ok">content plane · {doc.blob.bytes.length} bytes (public-read)</Pill>{' '}
          {doc.derivedCid && committedCid ? (
            doc.derivedCid === committedCid ? (
              <Pill state="ok">✓ bytes re-hash to the committed doc CID</Pill>
            ) : (
              <Pill state="bad">✗ served bytes ≠ committed CID — MISMATCH</Pill>
            )
          ) : doc.derivedCid ? (
            <span class="lbl"> re-derived {short(doc.derivedCid)}</span>
          ) : null}
          {!props.verified && doc.derivedCid ? (
            <div class="ck-note" style={{ marginTop: '4px' }}>
              (comparison against the relay-asserted committed CID until the chain fold lands)
            </div>
          ) : null}
          {doc.parsed !== undefined ? (
            <div style={{ marginTop: '8px' }}>
              <JsonView value={doc.parsed} />
            </div>
          ) : doc.pretty ? (
            <pre style={{ whiteSpace: 'pre-wrap', margin: '8px 0 0', fontSize: '11px' }}>
              {doc.pretty}
            </pre>
          ) : doc.binary ? (
            <div class="muted" style={{ marginTop: '6px' }}>
              binary payload — not rendered
            </div>
          ) : null}
        </>
      ) : doc.blob.gated ? (
        <>
          <Pill state="warn">gated · HTTP {doc.blob.status}</Pill>
          <div class="ck-note" style={{ marginTop: '6px' }}>
            Document bytes are on the content plane and require a{' '}
            <Term word="standing public-read grant" def={GLOSSARY['standingGrant'] ?? ''} /> or an
            identity proof. The committed document CID above is verified, so you know exactly what
            the bytes must hash to.
          </div>
        </>
      ) : doc.blob.status === 404 ? (
        <>
          <Pill state="warn">not materialized · HTTP 404</Pill>
          <div class="ck-note" style={{ marginTop: '6px' }}>
            This relay proves the chain but does not hold (or does not serve) the bytes.
          </div>
        </>
      ) : (
        <>
          <Pill state="warn">
            byte fetch failed{doc.blob.status ? ` · HTTP ${doc.blob.status}` : ''}
          </Pill>
        </>
      )}
    </Panel>
  );
};
