package main

import (
	"math"
	"time"
)

// BBR congestion control for delay mode, following
// draft-ietf-ccwg-bbr. The bottleneck bandwidth estimate is a
// windowed maximum of delivery-rate samples over the last ten
// rounds; the propagation delay estimate is a minimum-RTT
// filter with a ten-second expiry. Pacing rate and inflight
// cap derive from those two estimates and the mode gains:
//
//   - STARTUP probes with a pacing gain of 2.89 until the
//     bandwidth estimate stops growing by at least 25% per
//     round for three rounds (full bandwidth), then DRAIN
//     paces at 1/2.89 to empty the queue STARTUP built.
//   - PROBE_BW cycles pacing gains
//     [1.25, 0.75, 1, 1, 1, 1, 1, 1], advancing per round once
//     at least one minRTT has elapsed in the phase.
//   - PROBE_RTT caps inflight at four packets for 200ms when
//     the minRTT filter expires, so a fresh propagation
//     sample is measured with an empty queue.
//   - The cwnd gain is 2 in DRAIN and PROBE_BW and 1.5 in
//     STARTUP, so the inflight cap is gain*BDP plus an
//     ACK-aggregation allowance. Loss does not cut cwnd
//     in this mode.
//
// All rates and byte counts here are wire bytes: delivery
// samples count sealed datagram lengths, pacing tokens are
// charged sealed lengths, and inflightByt counts the sealed
// length charged at first send. The send-window selection
// estimates a not-yet-sealed packet at data+prefix, a few
// percent under its sealed length; the next pass accounts
// the exact charge.

type bbrMode int

const (
	bbrStartup bbrMode = iota
	bbrDrain
	bbrProbeBW
	bbrProbeRTT
)

const (
	bbrStartupGain  = 2.89
	bbrDrainGain    = 1 / bbrStartupGain
	bbrCwndGain     = 2.0
	bbrBwWindow     = 10 // rounds in the bandwidth max filter
	bbrMinRTTWindow = 10 * time.Second
	bbrProbeRTTTime = 200 * time.Millisecond
	// bbrMSS is the wire size of a full packet, the unit of
	// the four-packet minimum window and PROBE_RTT cap.
	bbrMSS = udpMaxChunk + udpDataPrefix
	// bbrMinWindow floors the inflight cap outside
	// PROBE_RTT. On a fast path the propagation BDP can
	// be a few packets while processing and queueing
	// RTT is milliseconds; a four-packet window then
	// cannot generate the duplicate ACKs loss recovery
	// needs and one hole freezes the trunk.
	bbrMinWindow = 32 * bbrMSS
	// bbrRTTFloor floors the RTT used for BDP sizing:
	// sub-millisecond propagation does not mean the
	// ACK clock runs that fast.
	bbrRTTFloor = 5 * time.Millisecond
	// bbrFilterMinAge keeps a bandwidth sample in the
	// max filter at least this long, so rounds at
	// millisecond RTT cannot expire a proven estimate
	// in ten milliseconds of batch gaps.
	bbrFilterMinAge = 100 * time.Millisecond
	// bbrProbeDrained is the inflight level that counts
	// as drained to the PROBE_RTT cap: four full wire
	// datagrams, since sealed packets run larger than
	// the MSS unit the cap is expressed in and a
	// threshold at exactly the cap is never reached
	// while the probe flight itself is inflight.
	bbrProbeDrained = 4 * udpMaxTotal
)

var bbrProbeBWGains = [8]float64{1.25, 0.75, 1, 1, 1, 1, 1, 1}

// bbrBwSample is the best delivery-rate sample of one round.
type bbrBwSample struct {
	round int64
	bw    float64
	at    time.Time
}

type bbrState struct {
	// started reports whether a delivery-rate sample has
	// seeded the estimate. Before that, pacing falls back
	// to the window over the RTT baseline and cwnd grows
	// by slow start.
	started bool
	mode    bbrMode
	bw      float64 // wire bytes/sec, max-filtered estimate

	// delivered counts wire bytes acknowledged; deliveredAt
	// is when it last advanced. A packet snapshots both at
	// first send, and the ACK that retires it measures the
	// delivery rate over the interval since the snapshot.
	delivered   int64
	deliveredAt time.Time
	// nextRoundDelivered is the delivered count a packet
	// must have snapshotted at send for its ACK to end the
	// current round: roughly one round trip of ACK clock.
	nextRoundDelivered int64
	round              int64
	filter             []bbrBwSample

	// Full-bandwidth detection in STARTUP.
	fullBw      float64
	fullBwCount int

	cycleIdx int
	cycleAt  time.Time

	probeRTTUntil time.Time
	probeRTTPrev  bbrMode
	// probeRTTAt is when PROBE_RTT was entered and
	// probeMinRTT the smallest drained RTT sample from
	// a packet sent after entry; it becomes the
	// baseline at exit, so a queue-inflated sample
	// from the pre-probe flight cannot re-base it.
	probeRTTAt  time.Time
	probeMinRTT time.Duration
	// probeRTTPending is set by idle aging: the minRTT
	// filter expired while idle, so the first
	// non-app-limited ACK batch on resume enters PROBE_RTT.
	probeRTTPending bool

	// extraAcked is an EWMA of ACK aggregation: bytes acked
	// beyond what the bandwidth estimate predicts over the
	// ACK interval. It is added to the inflight cap so
	// aggregated ACKs do not leave the pipe underfilled
	// between bursts.
	extraAcked float64
	lastAckAt  time.Time
	// collapseCount counts consecutive batches meeting
	// the bottleneck-collapse test; the filter expires
	// only on the second, so one jittered batch cannot
	// discard the estimate.
	collapseCount int
	// minRTTConfirms counts low-inflight confirmations
	// accepted for the standing baseline value, and
	// minRTTBornAt is when that value was set. At most
	// one low-inflight confirmation extends the filter,
	// and no confirmation extends a baseline older than
	// sixty seconds, so a baseline set above the true
	// propagation delay cannot be confirmed forever by
	// queue-inflated samples.
	minRTTConfirms int
	minRTTBornAt   time.Time
	// capLimitedSince is when the current receive-window
	// cap episode began, and capLimitedHighRTT whether
	// samples during it ran far above the baseline. The
	// end of a sustained episode re-enters STARTUP: the
	// estimate was frozen or seeded at the cap while the
	// path may have had far more capacity.
	capLimitedSince   time.Time
	capLimitedHighRTT bool
	// highRTTRounds counts consecutive rounds with RTT
	// far above the baseline and delivery below the
	// estimate, the standing-queue signature that
	// triggers a drain and filter cap.
	highRTTRounds int
	// lastStartupAt bounds STARTUP re-entry from
	// probe and cap-open triggers.
	lastStartupAt time.Time
	// roundDelivered and roundAt anchor the current
	// round's delivered count and start, so a sample
	// can be bounded by the round's average delivery
	// rate instead of one compressed ACK batch.
	roundDelivered int64
	roundAt        time.Time
	// probeUpRepeats counts up-probe phase repeats and
	// probeUpPending records delivery above the estimate
	// with an empty queue since the last cycle advance,
	// evidence that arrives a round after the up phase
	// that sent it.
	probeUpRepeats int
	probeUpPending bool
	probeUpRounds  int
	maxSampleRatio float64

	// pending carries the per-packet snapshot of the latest
	// packet an ACK batch retired, filled by
	// processAckLocked for ccSampleLocked to consume.
	pending      bbrAckInfo
	pendingValid bool
}

// bbrAckInfo is one ACK batch's delivery-rate inputs.
type bbrAckInfo struct {
	wire        int64 // wire bytes acked in the batch
	delivered   int64 // latest acked packet's snapshot
	deliveredAt time.Time
	firstSent   time.Time
	sentAt      time.Time
	appLimited  bool
	capLimited  bool
	// batchFirstSent is the first-send time of the
	// earliest packet the batch retired, so the sample
	// can be bounded by the batch's send span.
	// batchDelivered and batchDeliveredAt are that
	// packet's delivery snapshot.
	batchFirstSent   time.Time
	batchDelivered   int64
	batchDeliveredAt time.Time
}

// pacingGainLocked is the pacing gain for the current mode.
// Before the first sample seeds the estimate there is no
// mode yet; a preset estimate (tests, or a mode switch)
// probes at the PROBE_BW up-gain.
func (u *udpSession) bbrPacingGainLocked() float64 {
	if !u.bbr.started {
		return bbrProbeBWGains[0]
	}
	switch u.bbr.mode {
	case bbrStartup:
		return bbrStartupGain
	case bbrDrain:
		return bbrDrainGain
	case bbrProbeBW:
		return bbrProbeBWGains[u.bbr.cycleIdx]
	default: // PROBE_RTT paces at the estimate.
		return 1
	}
}

// bbrBDPLocked is the bandwidth-delay product in wire bytes,
// or 0 without both estimates. An expired minRTT falls back
// to the last measured value so caps do not collapse while
// PROBE_RTT refreshes it.
func (u *udpSession) bbrBDPLocked(now time.Time) float64 {
	bw := u.ccBwEstLocked()
	if bw <= 0 {
		return 0
	}
	rtt := u.ccMinRTTAtLocked(now)
	if rtt <= 0 {
		rtt = u.minRTT
	}
	if rtt <= 0 {
		rtt = u.srtt
	}
	if rtt <= 0 {
		return 0
	}
	if rtt < bbrRTTFloor {
		rtt = bbrRTTFloor
	}
	return bw * rtt.Seconds()
}

// bbrInflightCapLocked is the inflight cap in wire bytes:
// cwnd gain times BDP plus the aggregation allowance, at
// least four packets, and exactly four packets in PROBE_RTT.
func (u *udpSession) bbrInflightCapLocked(now time.Time) int {
	if u.bbr.started && u.bbr.mode == bbrProbeRTT {
		// Four full wire datagrams: sealed packets
		// run larger than the MSS unit, and a cap of
		// four MSS admits only three of them.
		return bbrProbeDrained
	}
	bdp := u.bbrBDPLocked(now)
	if bdp <= 0 {
		return 0
	}
	gain := bbrCwndGain
	if u.bbr.started && u.bbr.mode == bbrStartup {
		// A smaller inflight gain in STARTUP bounds
		// the queue the startup pacing gain builds:
		// at gain two the standing queue is a full
		// BDP before full-bandwidth detection exits,
		// which on a slow link is the whole delay
		// budget. Delivery still grows by half per
		// round, past the full-bandwidth threshold.
		gain = 1.5
	}
	capF := gain*bdp + u.bbr.extraAcked
	if capF < bbrMinWindow {
		capF = bbrMinWindow
	}
	return clampCapBytes(capF)
}

// bbrStampLocked snapshots the delivery state into a packet
// at first send. Retransmissions keep the first snapshot, so
// their delivery interval includes the loss recovery time
// and the sample reads low rather than inflating the
// estimate.
func (u *udpSession) bbrStampLocked(p *udpPkt, now time.Time) {
	if !p.bbrFirstSent.IsZero() {
		return
	}
	p.bbrDelivered = u.bbr.delivered
	p.bbrDeliveredAt = u.bbr.deliveredAt
	if p.bbrDeliveredAt.IsZero() {
		p.bbrDeliveredAt = now
	}
	// A snapshot stamp from before an idle span makes
	// the first resumed flight sample over the whole
	// span, seeding a rate far below the path. The
	// delivered count in the snapshot already excludes
	// everything before the send, so the stamp is
	// clamped to about one RTT before the send.
	rttEst := u.minRTT
	if rttEst <= 0 {
		rttEst = u.srtt
	}
	if rttEst <= 0 {
		rttEst = 100 * time.Millisecond
	}
	if floor := now.Add(-rttEst); p.bbrDeliveredAt.Before(floor) {
		p.bbrDeliveredAt = floor
	}
	p.bbrFirstSent = now
	// App-limited at send: less than half the window was
	// inflight or backlogged, so delivery measures demand
	// rather than capacity. Backlog already includes
	// this packet at stamp time. The backlog form covers
	// a window that has already shrunk to the trickle
	// rate: inflight then fills much of the small window
	// and the half-window test alone reads demand as
	// capacity, exiting STARTUP at the trickle rate.
	// With almost nothing backlogged behind it and
	// inflight well inside the window, the sender is
	// demand-limited however small the window has become.
	p.bbrAppLimited = float64(u.inflightByt+u.backlogByt) <
		u.cwnd/2 ||
		(u.backlogByt <= udpMaxChunk &&
			float64(u.inflightByt) < u.cwnd/2)
	// Cap-limited at send: the advertised receive window
	// is the binding window while demand is backlogged,
	// so delivery measures the cap, not the path. The
	// inflight cap from the bandwidth model is not an
	// external cap and does not count here.
	p.bbrCapLimited = u.rwndRemote > 0 &&
		float64(u.rwndRemote) < u.cwnd &&
		float64(u.inflightByt+u.backlogByt) >=
			float64(u.rwndRemote)/2
}

// bbrIdleLocked applies delay-mode idle aging: the bandwidth
// estimate is retained, the minRTT filter expires by its
// stamp, srtt is cleared so the RTO does not run on a stale
// path, token balances clamp to the pacing burst so resume
// cannot dump an accumulated burst, and PROBE_RTT is armed
// for the first non-app-limited ACK batch. Reports whether
// aging happened.
func (u *udpSession) bbrIdleLocked(now time.Time) bool {
	if u.lastRTTAt.IsZero() || now.Sub(u.lastRTTAt) <= bbrMinRTTWindow {
		return false
	}
	u.srtt = 0
	u.rttvar = 0
	if u.bbr.started || u.ccBwEstLocked() > 0 {
		u.bbr.probeRTTPending = true
	}
	// Bound the window by the retained estimate until fresh
	// samples re-derive it. Resume inflight is held to
	// about one BDP (half the cap, whose gain is two):
	// the full cap dumped into a path that may have
	// changed during the idle span is a standing queue
	// before the first ACK can judge it.
	if cap := u.bbrInflightCapLocked(now); cap > 0 {
		resume := float64(cap) / 2
		if resume < 4*bbrMSS {
			resume = 4 * bbrMSS
		}
		if u.cwnd > resume {
			u.cwnd = resume
			u.ssthresh = u.cwnd
		}
	}
	u.lastRTTAt = now
	if rate := u.paceRateLocked(); rate > 0 {
		if burst := paceBurst(rate); u.tokens > burst {
			u.tokens = burst
		}
		if burst := ccExemptBurst(rate, u.cwnd); u.exemptTokens > burst {
			u.exemptTokens = burst
		}
		if burst := ccDroppableBurst(rate); u.droppableTokens > burst {
			u.droppableTokens = burst
		}
	}
	return true
}

// bbrSampleLocked folds one ACK batch into the BBR state:
// delivery-rate sample, round counting, max filter, mode
// transitions, minRTT filter, and the cwnd target. rtt is 0
// when the batch carries no valid RTT sample; ackedBytes is
// the payload-plus-prefix count, used only when no
// per-packet snapshot is pending (direct test drives), in
// which case it is treated as wire bytes acked over the
// interval since the previous batch.
func (u *udpSession) bbrSampleLocked(rtt time.Duration,
	ackedBytes int, now time.Time) {
	b := &u.bbr
	info, haveInfo := b.pending, b.pendingValid
	b.pending, b.pendingValid = bbrAckInfo{}, false

	// minRTT expiry is judged before this sample refreshes
	// the filter, so an expired filter arms PROBE_RTT even
	// when the sample itself is the fresh measurement.
	if b.minRTTBornAt.IsZero() && !u.minRTTAt.IsZero() {
		b.minRTTBornAt = u.minRTTAt
	}
	expired := b.probeRTTPending ||
		(u.minRTT > 0 && !u.minRTTAt.IsZero() &&
			now.Sub(u.minRTTAt) > bbrMinRTTWindow) ||
		(u.minRTT > 0 && !b.minRTTBornAt.IsZero() &&
			now.Sub(b.minRTTBornAt) > 6*bbrMinRTTWindow)

	ackedWire := int64(0)
	sample := 0.0
	var sampleInterval time.Duration
	haveSample := false
	appLimited := false
	capLimited := false
	pktDelivered := b.delivered
	if haveInfo && info.wire > 0 {
		ackedWire = info.wire
		appLimited = info.appLimited
		capLimited = info.capLimited
		pktDelivered = info.delivered
		// Delivery rate over the longer of the ACK-side
		// interval (snapshot delivered stamp to now) and
		// the send-side interval (first send to latest
		// send), so ACK compression cannot inflate it.
		interval := now.Sub(info.deliveredAt)
		if send := info.sentAt.Sub(info.firstSent); send > interval {
			interval = send
		}
		if interval > 0 {
			sampleInterval = interval
			delivered := b.delivered + ackedWire - info.delivered
			if delivered > 0 {
				sample = float64(delivered) / interval.Seconds()
				haveSample = true
			}
		}
		// The earliest packet in the batch carries an
		// older snapshot: its interval spans the whole
		// batch, so a jitter-compressed ACK burst that
		// inflates the latest packet's sample is bounded
		// by the batch-span sample. The send span bounds
		// it the same way from the other side: delivery
		// over the batch cannot exceed the rate the
		// batch was sent at, plus one packet interval.
		if haveSample && !info.batchDeliveredAt.IsZero() {
			if iv := now.Sub(info.batchDeliveredAt); iv > 0 {
				delivered := b.delivered + ackedWire -
					info.batchDelivered
				if delivered > 0 {
					if s := float64(delivered) /
						iv.Seconds(); s < sample {
						sample = s
					}
				}
			}
		}
		if haveSample && !info.batchFirstSent.IsZero() &&
			info.sentAt.After(info.batchFirstSent) {
			span := info.sentAt.Sub(info.batchFirstSent)
			// Add one average packet interval: the
			// span between first and last send
			// excludes the last packet's own spacing.
			if ackedWire > 0 && span > 0 {
				span += span / time.Duration(
					max(1, ackedWire/(udpMaxChunk+udpDataPrefix)-1))
			}
			if s := float64(ackedWire) / span.Seconds(); s < sample {
				sample = s
			}
		}
	} else if ackedBytes > 0 {
		ackedWire = int64(ackedBytes)
		appLimited = float64(u.inflightByt+u.backlogByt+ackedBytes) <
			u.cwnd/2
		pktDelivered = b.delivered
		if !b.lastAckAt.IsZero() && now.After(b.lastAckAt) {
			sampleInterval = now.Sub(b.lastAckAt)
			sample = float64(ackedWire) /
				sampleInterval.Seconds()
			haveSample = true
		}
	}
	// A batch that leaves almost nothing inflight or
	// backlogged is app-limited at ACK time as well.
	if ackedWire > 0 &&
		float64(u.inflightByt+u.backlogByt)+float64(ackedWire) <
			u.cwnd/2 {
		appLimited = true
	}
	// Cap-limited delivery measures the advertised
	// window, not the path, exactly as app-limited
	// delivery measures demand: both are limited for
	// filter, round, and full-bandwidth purposes.
	limited := appLimited || capLimited
	bwBefore := b.bw
	// Bound the sample by the current round's average
	// delivery rate: ACK compression inside a round
	// cannot create delivered bytes, so a batch sample
	// far above the round average is timing, not
	// capacity. The allowance covers a probe phase
	// whose delivery is still ramping inside the round.
	if haveSample && !limited && ackedWire > 0 &&
		rtt > 0 && u.minRTT > 0 && rtt > u.minRTT*5/4 &&
		!b.roundAt.IsZero() && now.After(b.roundAt) {
		elapsed := now.Sub(b.roundAt)
		if u.minRTT <= 0 || elapsed >= u.minRTT/4 {
			delivered := b.delivered + ackedWire -
				b.roundDelivered
			if delivered > 0 {
				avg := float64(delivered) / elapsed.Seconds()
				if cap := avg * 1.03; sample > cap {
					sample = cap
				}
			}
		}
	}

	// minRTT filter update. A sample below the standing
	// value always refreshes it. An expired filter is
	// re-based on a larger sample only from a drained
	// PROBE_RTT, where the queue is empty by
	// construction, or from a low-inflight sample near
	// the old value: a queue-inflated sample taken the
	// moment the filter expires otherwise becomes the
	// propagation baseline for the next window and
	// inflates every BDP derived from it. An unaccepted
	// expired sample leaves PROBE_RTT armed.
	minRTTRefreshed := false
	if rtt > 0 {
		switch {
		case u.minRTT == 0 || rtt < u.minRTT:
			u.minRTT, u.minRTTAt = rtt, now
			u.minRTTPrev = 0
			b.minRTTConfirms = 0
			b.minRTTBornAt = now
			minRTTRefreshed = true
		case b.mode == bbrProbeRTT &&
			u.inflightByt <= bbrProbeDrained &&
			(!haveInfo ||
				!info.firstSent.Before(b.probeRTTAt)):
			if b.probeMinRTT == 0 || rtt < b.probeMinRTT {
				b.probeMinRTT = rtt
			}
			minRTTRefreshed = true
		case expired && ackedWire == 0 &&
			u.inflightByt <= bbrProbeDrained:
			// No delivery and nothing inflight: the
			// sample carries no queue of ours, so it
			// re-bases an expired filter even when
			// the path lengthened.
			u.minRTT, u.minRTTAt = rtt, now
			u.minRTTPrev = 0
			b.minRTTConfirms = 0
			b.minRTTBornAt = now
			minRTTRefreshed = true
		case expired && u.inflightByt <= bbrProbeDrained &&
			rtt <= u.minRTT+u.minRTT/4:
			u.minRTTAt = now
			b.minRTTConfirms++
			minRTTRefreshed = true
		case !expired && !u.minRTTAt.IsZero() &&
			now.Sub(u.minRTTAt) > bbrMinRTTWindow/2 &&
			rtt <= u.minRTT+u.minRTT/8 &&
			((u.inflightByt <= bbrProbeDrained &&
				b.minRTTConfirms < 1) ||
				rtt <= u.minRTT+u.minRTT/16):
			// A sample near the baseline in the second
			// half of the filter window confirms it
			// still describes the path, so steady
			// traffic does not pay a PROBE_RTT stall
			// every window for a baseline it keeps
			// confirming. At high inflight only a
			// sample very near the baseline confirms,
			// and low-inflight confirmation is capped
			// once per baseline value: a queue-inflated
			// sample near a baseline that was itself
			// set above the propagation delay otherwise
			// confirms it forever, PROBE_RTT never
			// runs, and every BDP stays inflated. The
			// baseline age cap in the expiry test
			// bounds even confirmed baselines.
			u.minRTTAt = now
			if u.inflightByt <= bbrProbeDrained {
				b.minRTTConfirms++
			}
		}
	}

	// Samples taken while inflight is capped by
	// PROBE_RTT, and app-limited samples, measure the
	// cap or the demand rather than the path: they do
	// not enter the bandwidth filter, advance rounds
	// (which would expire real samples at trickle
	// pace), or feed the aggregation allowance.
	probeSample := b.mode == bbrProbeRTT
	roundStart := false
	if ackedWire > 0 {
		// ACK aggregation allowance: bytes beyond what the
		// estimate predicts over the ACK interval, EWMA
		// decayed and capped at half a BDP, so jittered
		// ACK return cannot add a whole extra BDP of
		// standing queue on top of the cwnd gain.
		if b.bw > 0 && !limited && !probeSample &&
			!b.lastAckAt.IsZero() && now.After(b.lastAckAt) {
			expected := b.bw * now.Sub(b.lastAckAt).Seconds()
			extra := float64(ackedWire) - expected
			if extra < 0 {
				extra = 0
			}
			b.extraAcked = 0.75*b.extraAcked + 0.25*extra
			// The allowance is smaller in STARTUP and
			// DRAIN, where the inflight cap already
			// stands at twice the BDP and aggregation
			// headroom adds directly to the queue
			// STARTUP builds.
			allow := 0.5
			if b.mode == bbrStartup {
				allow = 0
			} else if b.mode == bbrDrain {
				allow = 0.25
			}
			if bdp := u.bbrBDPLocked(now); bdp > 0 &&
				b.extraAcked > bdp*allow {
				b.extraAcked = bdp * allow
			}
		}
		b.delivered += ackedWire
		b.deliveredAt = now
		b.lastAckAt = now
		if !limited && !probeSample &&
			pktDelivered >= b.nextRoundDelivered {
			b.round++
			b.nextRoundDelivered = b.delivered
			b.roundDelivered = b.delivered
			b.roundAt = now
			roundStart = true
		} else if b.roundAt.IsZero() && !limited && !probeSample {
			b.roundDelivered = b.delivered
			b.roundAt = now
		}
	}

	// Bottleneck collapse: delivery far below the estimate
	// with RTT far above the propagation baseline means the
	// path shrank under a standing queue. The ten-round max
	// filter would otherwise hold the old rate for ten
	// queue-inflated rounds, pacing into the queue the whole
	// time. Expire the filter so the estimate follows the
	// measured delivery rate; ordinary jitter and cross
	// traffic do not combine a fourfold rate drop with a
	// doubled RTT.
	// The test runs only where pacing is at or above
	// the estimate: in DRAIN, the PROBE_BW down phase,
	// and PROBE_RTT a low delivery rate is the sender's
	// own doing, and expiring the filter there collapses
	// the estimate to the probe rate. Two consecutive
	// qualifying batches are required, so one jittered
	// batch cannot discard it either.
	pacingLimited := probeSample || b.mode == bbrDrain ||
		(b.mode == bbrProbeBW &&
			bbrProbeBWGains[b.cycleIdx] < 1)
	// Window-limited delivery is not collapse: when
	// inflight stands at the cap, delivery measures
	// cap/RTT, so a lengthened route or delayed ACKs
	// read as a rate drop the sender imposed on
	// itself. Only delivery far below the estimate
	// with inflight well above the BDP (a standing
	// queue the path is not draining) is collapse.
	windowLimited := false
	if cap := u.bbrInflightCapLocked(now); cap > 0 &&
		rtt > 0 && sample > 0 &&
		sample >= 0.8*float64(cap)/rtt.Seconds() {
		windowLimited = true
	}
	if b.started && haveSample && !limited &&
		!pacingLimited && !windowLimited && sample > 0 &&
		b.bw > 0 && sample < b.bw/4 && rtt > 0 &&
		u.minRTT > 0 && rtt > 2*u.minRTT {
		b.collapseCount++
		if b.collapseCount >= 2 {
			b.filter = nil
			b.collapseCount = 0
		}
	} else if haveSample && !limited && !probeSample {
		b.collapseCount = 0
	}
	// A limited sample before any estimate exists still
	// proves a lower bound on capacity: delivery at that
	// rate happened. Seeding from it bounds pacing and
	// the inflight cap when bulk follows trickle or a
	// capped window opens, instead of leaving cwnd to
	// grow unbounded with no estimate to check it. It
	// seeds only; limited samples never update a
	// standing estimate.
	seedPrompt := sampleInterval > 0 &&
		sampleInterval <= 250*time.Millisecond
	if u.minRTT > 0 && sampleInterval > 0 &&
		sampleInterval <= 4*u.minRTT {
		seedPrompt = true
	}
	if haveSample && limited && !probeSample && !b.started &&
		u.bwEst <= 0 && seedPrompt &&
		sample >= 4096 && !math.IsNaN(sample) &&
		!math.IsInf(sample, 0) {
		if u.ceiling > 0 && sample > u.ceiling {
			sample = u.ceiling
		}
		b.filter = []bbrBwSample{{round: b.round, bw: sample, at: now}}
		b.bw = sample
		b.started = true
		b.mode = bbrStartup
		b.fullBw = sample
		b.fullBwCount = 0
		u.bwEst = sample
		u.bwEstAt = now
		u.clearAgedLocked()
	}
	// Pacing-limited samples (drain or down-probe gain)
	// measure the sender's own rate, not the path: they
	// enter the filter only when they prove more than
	// the standing estimate.
	if haveSample && !limited && !probeSample && sample > 0 &&
		!(pacingLimited && b.started && sample <= b.bw &&
			u.minRTT > 0 && u.minRTT < 10*time.Millisecond) &&
		!math.IsNaN(sample) && !math.IsInf(sample, 0) {
		if u.ceiling > 0 && sample > u.ceiling {
			sample = u.ceiling
		}
		// Windowed maximum over the last ten rounds: keep
		// the best sample per round, drop rounds that fell
		// out of the window, and take the maximum. Lower
		// samples (drain pacing, aggregation gaps) do not
		// drag the estimate down inside the window. A
		// sample also stays for a minimum wall time, so
		// millisecond rounds cannot expire it in a batch
		// gap.
		if n := len(b.filter); n > 0 &&
			b.filter[n-1].round == b.round {
			if sample > b.filter[n-1].bw {
				b.filter[n-1].bw = sample
				b.filter[n-1].at = now
			}
		} else {
			b.filter = append(b.filter,
				bbrBwSample{round: b.round, bw: sample, at: now})
		}
		kept := b.filter[:0]
		bw := 0.0
		for _, s := range b.filter {
			if s.round > b.round-bbrBwWindow ||
				(u.minRTT > 0 && u.minRTT < 10*time.Millisecond &&
					now.Sub(s.at) < bbrFilterMinAge) {
				kept = append(kept, s)
				if s.bw > bw {
					bw = s.bw
				}
			}
		}
		b.filter = kept
		if bw > 0 {
			if bw > b.bw {
				u.bwEstAt = now
			}
			b.bw = bw
			b.started = true
			u.bwEst = bw
			u.clearAgedLocked()
		}
	}

	if !b.started {
		return
	}

	// Cap-episode and standing-queue tracking, and
	// STARTUP re-entry. A sustained receive-window cap
	// freezes or seeds the estimate at the cap rate;
	// when it opens, the PROBE_BW cycle would take many
	// rounds to probe back to capacity, so a sustained
	// episode ends in STARTUP instead. Delivery above
	// the estimate with an empty queue in PROBE_BW is
	// the same signature from a capacity increase: the
	// up-probe found more than the estimate, and
	// STARTUP follows it at startup gain rather than
	// one cycle phase at a time. Both are rate-limited
	// so a stable path does not cycle through STARTUP.
	enterStartup := func() {
		if !b.lastStartupAt.IsZero() &&
			now.Sub(b.lastStartupAt) < 5*time.Second {
			return
		}
		b.lastStartupAt = now
		b.mode = bbrStartup
		b.fullBw = b.bw
		b.fullBwCount = 0
	}
	if capLimited && ackedWire > 0 {
		if b.capLimitedSince.IsZero() {
			b.capLimitedSince = now
			b.capLimitedHighRTT = false
		}
		if rtt > 0 && u.minRTT > 0 && rtt > u.minRTT*3/2 {
			b.capLimitedHighRTT = true
		}
	} else if !b.capLimitedSince.IsZero() && ackedWire > 0 &&
		!limited {
		sustained := now.Sub(b.capLimitedSince)
		need := time.Second
		if u.minRTT > 0 && 2*u.minRTT > need {
			need = 2 * u.minRTT
		}
		b.capLimitedSince = time.Time{}
		highRTT := b.capLimitedHighRTT
		b.capLimitedHighRTT = false
		if sustained >= need &&
			(b.mode == bbrProbeBW || b.mode == bbrDrain) &&
			(highRTT || sustained >= 2*need) {
			enterStartup()
		}
	}
	// The up-probe phase repeats while it keeps finding
	// capacity with an empty queue (see the cycle
	// advance below), which ramps a capacity increase
	// at probe gain per round instead of one up phase
	// per cycle.
	if b.mode == bbrProbeBW && haveSample && bwBefore > 0 {
		if ratio := sample / bwBefore; ratio > b.maxSampleRatio {
			b.maxSampleRatio = ratio
		}
	}
	if b.mode == bbrProbeBW && haveSample && !limited &&
		bwBefore > 0 && sample > bwBefore*1.03 &&
		rtt > 0 && u.minRTT > 0 && rtt <= u.minRTT*6/5 {
		if bdp := u.bbrBDPLocked(now); bdp <= 0 ||
			float64(u.inflightByt) <= bdp*1.5 {
			b.probeUpPending = true
			if roundStart {
				b.probeUpRounds++
				if b.probeUpRounds >= 2 {
					b.probeUpRounds = 0
					enterStartup()
				}
			}
		}
	} else if roundStart && b.mode == bbrProbeBW {
		b.probeUpRounds = 0
	}
	// Standing queue: RTT far above the baseline for
	// consecutive rounds while delivery runs below the
	// estimate means the estimate stands above the
	// bottleneck share and pacing keeps the queue full.
	// Drain it and cap the filter at the measured
	// delivery, instead of waiting out the max filter.
	// A lengthened route delivers at the estimate and
	// does not trigger this.
	if roundStart && haveSample && !limited && !probeSample &&
		b.mode == bbrProbeBW && rtt > 0 && u.minRTT > 0 &&
		rtt > u.minRTT*7/4 && bwBefore > 0 &&
		sample < bwBefore*0.95 {
		b.highRTTRounds++
		if b.highRTTRounds >= 3 {
			b.highRTTRounds = 0
			// Drain pacing empties the queue; the
			// filter is left standing, since the
			// sample under cross traffic measures
			// the share, not the path, and capping
			// to it would strand the estimate when
			// the cross traffic ends. A sustained
			// collapse still expires the filter
			// through the collapse test above.
			b.mode = bbrDrain
		}
	} else if roundStart && rtt > 0 && u.minRTT > 0 &&
		rtt < u.minRTT*5/4 {
		// Hysteresis: only a round near the baseline
		// clears the standing-queue count, so jittered
		// RTT samples do not reset it between rounds
		// that each show the queue.
		b.highRTTRounds = 0
	}

	// PROBE_RTT entry: the minRTT filter expired and this
	// batch is real delivery, not app-limited idle trickle.
	// Inflight already at or below four packets measures a
	// queue-free RTT without the cap, so it only refreshes
	// the filter.
	if expired && ackedWire > 0 && !limited &&
		b.mode != bbrProbeRTT {
		if u.inflightByt > 4*bbrMSS {
			b.probeRTTPrev = b.mode
			b.mode = bbrProbeRTT
			b.probeRTTUntil = now.Add(bbrProbeRTTTime)
			b.probeRTTAt = now
			b.probeMinRTT = 0
			b.probeRTTPending = false
			// Stamp the filter at entry: the probe
			// is the refresh, and an exit by
			// overrun without a drained sample
			// must not re-enter on the next batch
			// against the same expiry. A drained
			// probe sample re-bases the value.
			u.minRTTAt = now
		} else if minRTTRefreshed {
			// Low inflight already measured a
			// queue-free sample the filter
			// accepted; no cap is needed.
			b.probeRTTPending = false
		}
		// Otherwise the sample was not accepted as a
		// baseline and the probe stays armed for the
		// next backlogged batch.
	} else if minRTTRefreshed &&
		u.inflightByt <= bbrProbeDrained {
		b.probeRTTPending = false
	}

	switch b.mode {
	case bbrStartup:
		// Full-bandwidth detection counts only rounds
		// with a real delivery sample: app-limited rounds
		// measure demand, so their lack of growth says
		// nothing about the path.
		if roundStart && !limited && haveSample {
			if b.bw >= b.fullBw*1.25 {
				b.fullBw = b.bw
				b.fullBwCount = 0
			} else {
				b.fullBwCount++
				if b.fullBwCount >= 3 {
					b.mode = bbrDrain
				}
			}
		}
		fallthrough
	case bbrDrain:
		if b.mode == bbrDrain {
			if bdp := u.bbrBDPLocked(now); bdp > 0 &&
				float64(u.inflightByt) <= bdp {
				b.mode = bbrProbeBW
				// Randomize the probe phase: flows
				// that start together otherwise
				// probe up and down in lockstep and
				// the phase-locked split persists.
				u.rngMu.Lock()
				b.cycleIdx = int(splitmix(&u.rng) %
					uint64(len(bbrProbeBWGains)))
				u.rngMu.Unlock()
				b.cycleAt = now
			}
		}
	case bbrProbeBW:
		minRTT := u.ccMinRTTAtLocked(now)
		if minRTT <= 0 {
			minRTT = u.minRTT
		}
		if ackedWire > 0 && !limited && minRTT > 0 &&
			now.Sub(b.cycleAt) >= minRTT &&
			(roundStart || now.Sub(b.cycleAt) >= 2*minRTT) {
			// Stay in the up-probe phase while it
			// keeps finding capacity above the
			// estimate with the queue empty: a
			// capacity increase then ramps at probe
			// gain per round instead of waiting out
			// the rest of the cycle between up
			// phases. On a stable path the up phase
			// builds queue, RTT rises past the gate,
			// and the cycle advances as usual.
			// The evidence arrives a round after the
			// up phase sent it, during the down
			// phase: bounce back to the up phase
			// there as well.
			stayUp := b.probeUpPending ||
				(b.cycleIdx <= 1 && haveSample &&
					bwBefore > 0 &&
					sample > bwBefore*1.02 &&
					rtt > 0 && rtt <= minRTT*6/5)
			b.probeUpPending = false
			if stayUp {
				if bdp := u.bbrBDPLocked(now); bdp > 0 &&
					float64(u.inflightByt) > bdp*1.5 {
					stayUp = false
				}
			}
			if stayUp {
				b.cycleIdx = 0
				b.probeUpRepeats++
			} else {
				b.cycleIdx = (b.cycleIdx + 1) %
					len(bbrProbeBWGains)
			}
			b.cycleAt = now
		}
	case bbrProbeRTT:
		// Exit after the probe interval once inflight
		// has drained to the cap and a packet sent
		// during the probe has been acked, so the
		// measurement the probe exists for has landed:
		// exiting on a pre-probe ACK the moment the
		// flight drains leaves the stale baseline in
		// place for another filter window. A bounded
		// overrun exits anyway if loss keeps inflight
		// above the cap or the probe flight unacked.
		if !now.Before(b.probeRTTUntil) && ackedWire > 0 &&
			((u.inflightByt <= bbrProbeDrained &&
				b.probeMinRTT > 0) ||
				now.Sub(b.probeRTTAt) >=
					2*u.minRTT+3*bbrProbeRTTTime) {
			if b.probeMinRTT > 0 && u.minRTT > 0 &&
				b.probeMinRTT > 4*u.minRTT {
				// A drained probe far above the
				// standing baseline measured a queue
				// the probe cannot drain (cross
				// traffic), not propagation: keep the
				// baseline rather than legitimizing
				// the queue in every BDP.
				u.minRTTAt = now
				b.probeMinRTT = 0
			} else if b.probeMinRTT > 0 {
				u.minRTT, u.minRTTAt = b.probeMinRTT, now
				u.minRTTPrev = 0
				b.minRTTConfirms = 0
				b.minRTTBornAt = now
				b.probeMinRTT = 0
			} else {
				// Exit by overrun without a drained
				// sample: the standing baseline gets
				// a fresh age bound from the probe,
				// so the age cap does not re-enter
				// PROBE_RTT on the next batch.
				b.minRTTBornAt = now
			}
			b.mode = b.probeRTTPrev
			if b.mode == bbrProbeRTT {
				b.mode = bbrProbeBW
			}
			if b.mode == bbrProbeBW {
				b.cycleAt = now
			}
		}
	}

	// cwnd is set from the BBR target each ACK batch, not
	// grown or halved: gain*BDP plus aggregation allowance,
	// floored at four packets, capped at four packets in
	// PROBE_RTT. A limited batch does not raise it:
	// demand or the advertised cap, not the path, sized
	// that delivery, and re-expanding the window ahead
	// of resumed demand dumps it into the bottleneck.
	// It does cap the window down to the target, so a
	// window grown before the estimate seeded cannot
	// stand above the model through a trickle.
	if cap := u.bbrInflightCapLocked(now); cap > 0 &&
		(!limited || b.mode == bbrProbeRTT ||
			u.cwnd > float64(cap)) {
		u.cwnd = float64(cap)
		if u.cwnd > 64<<20 {
			u.cwnd = 64 << 20
		}
		u.ssthresh = u.cwnd
	}
}

// noteRecvLocked tracks the received wire-byte rate as a
// leaky integrator with a 500ms time constant, so the ACK
// budget can be floored by the rate ACKs are actually
// needed at.
func (u *udpSession) noteRecvLocked(n int, now time.Time) {
	const tau = 500 * time.Millisecond
	if !u.recvRateAt.IsZero() && now.After(u.recvRateAt) {
		u.recvRate *= math.Exp(-now.Sub(u.recvRateAt).Seconds() /
			tau.Seconds())
	}
	u.recvRate += float64(n) / tau.Seconds()
	u.recvRateAt = now
}

// recvRateLocked is the decayed received wire-byte rate.
func (u *udpSession) recvRateLocked(now time.Time) float64 {
	if u.recvRateAt.IsZero() || u.recvRate <= 0 {
		return 0
	}
	const tau = 500 * time.Millisecond
	if now.After(u.recvRateAt) {
		return u.recvRate * math.Exp(
			-now.Sub(u.recvRateAt).Seconds()/tau.Seconds())
	}
	return u.recvRate
}

// ackThresholdLocked is how many received data packets
// one ACK covers. Two is the default for ACK clocking,
// but on an asymmetric path ACK wire bytes at that rate
// can rival the whole uplink estimate: the threshold
// rises so the ACK stream stays a bounded share of the
// pacing rate. ACKs are cumulative and the advertised
// window is large, so covering more packets per ACK
// costs no window clocking at bulk rates, and the
// delayed-ACK timer still bounds latency at low rates.
func (u *udpSession) ackThresholdLocked(now time.Time) int {
	recv := u.recvRateLocked(now)
	if recv <= 0 {
		return 2
	}
	rate := u.paceRateLocked()
	need := recv / (2 * udpMaxChunk) * ackDatagramBytes * 1.25
	switch {
	case need <= rate/4:
		return 2
	case need <= rate/2:
		return 4
	default:
		return 8
	}
}

// ackNeedRateLocked is the ACK datagram rate the current
// receive rate needs at the current ACK threshold: one
// worst-case ACK per threshold of full packets received,
// with a quarter of headroom.
func (u *udpSession) ackNeedRateLocked(now time.Time) float64 {
	threshold := float64(u.ackThresholdLocked(now))
	return u.recvRateLocked(now) / (threshold * udpMaxChunk) *
		ackDatagramBytes * 1.25
}

// grantQuantumLocked is the consumed-credit quantum one
// WIN grant covers. It grows on asymmetric paths, where
// a fixed small quantum makes WIN datagrams a material
// share of the uplink, and stays small where credit
// return latency clocks the sender.
func (u *udpSession) grantQuantumLocked(now time.Time) int64 {
	recv := u.recvRateLocked(now)
	rate := u.paceRateLocked()
	switch {
	case recv > 8*rate:
		return 256 << 10
	case recv > 2*rate:
		return 128 << 10
	default:
		return 64 << 10
	}
}

// winNeedRateLocked is the WIN datagram rate credit
// return needs at the current receive rate and grant
// quantum, at a worst-case datagram per grant.
func (u *udpSession) winNeedRateLocked(now time.Time) float64 {
	return u.recvRateLocked(now) /
		float64(u.grantQuantumLocked(now)) * ackDatagramBytes
}

// exemptBudgetRateLocked is the aggregate pacing-exempt
// refill rate: the exempt share of the pacing rate, floored
// by the ACK and WIN need at the current receive rate.
// Without the floor, a collapsed upload estimate starves
// ACKs for a fast download and the peer's window stalls.
// The need terms are themselves bounded by the ACK
// threshold and grant quantum scaling above, so the
// floor cannot claim multiples of a slow uplink.
func (u *udpSession) exemptBudgetRateLocked(rate float64,
	now time.Time) float64 {
	budget := ccBudgetRate(rate)
	if need := u.ackNeedRateLocked(now) +
		u.winNeedRateLocked(now); need > budget {
		budget = need
	}
	return budget
}

// droppableBudgetRateLocked is the droppable-lane refill
// rate: the droppable share of the pacing rate, floored
// by the WIN need at the current receive rate. WIN
// credit return rides this lane, and its need scales
// with the download rate and grant quantum, not with
// the upload estimate: tying the refill to a collapsed
// upload estimate alone rations credit return to a
// packet per refill interval and spirals the download
// down with it.
func (u *udpSession) droppableBudgetRateLocked(rate float64,
	now time.Time) float64 {
	budget := ccDroppableRate(rate)
	if need := u.winNeedRateLocked(now); need > budget {
		budget = need
	}
	return budget
}
