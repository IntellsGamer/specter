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
//   - The cwnd gain is 2 in STARTUP, DRAIN, and PROBE_BW, so
//     the inflight cap is 2*BDP plus an ACK-aggregation
//     allowance. Loss does not cut cwnd in this mode.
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
)

var bbrProbeBWGains = [8]float64{1.25, 0.75, 1, 1, 1, 1, 1, 1}

// bbrBwSample is the best delivery-rate sample of one round.
type bbrBwSample struct {
	round int64
	bw    float64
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
	return bw * rtt.Seconds()
}

// bbrInflightCapLocked is the inflight cap in wire bytes:
// cwnd gain times BDP plus the aggregation allowance, at
// least four packets, and exactly four packets in PROBE_RTT.
func (u *udpSession) bbrInflightCapLocked(now time.Time) int {
	if u.bbr.started && u.bbr.mode == bbrProbeRTT {
		return 4 * bbrMSS
	}
	bdp := u.bbrBDPLocked(now)
	if bdp <= 0 {
		return 0
	}
	capF := bbrCwndGain*bdp + u.bbr.extraAcked
	if capF < 4*bbrMSS {
		capF = 4 * bbrMSS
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
	p.bbrFirstSent = now
	// App-limited at send: less than half the window was
	// inflight or backlogged, so delivery measures demand
	// rather than capacity.
	p.bbrAppLimited = float64(u.inflightByt+u.backlogByt+len(p.data)) <
		u.cwnd/2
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
	// samples re-derive it.
	if cap := u.bbrInflightCapLocked(now); cap > 0 &&
		u.cwnd > float64(cap) {
		u.cwnd = float64(cap)
		u.ssthresh = u.cwnd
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
	expired := b.probeRTTPending ||
		(u.minRTT > 0 && !u.minRTTAt.IsZero() &&
			now.Sub(u.minRTTAt) > bbrMinRTTWindow)
	if rtt > 0 {
		if u.minRTT == 0 || rtt < u.minRTT || expired {
			u.minRTT, u.minRTTAt = rtt, now
			u.minRTTPrev = 0
		}
	}

	ackedWire := int64(0)
	sample := 0.0
	haveSample := false
	appLimited := false
	pktDelivered := b.delivered
	if haveInfo && info.wire > 0 {
		ackedWire = info.wire
		appLimited = info.appLimited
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
			delivered := b.delivered + ackedWire - info.delivered
			if delivered > 0 {
				sample = float64(delivered) / interval.Seconds()
				haveSample = true
			}
		}
	} else if ackedBytes > 0 {
		ackedWire = int64(ackedBytes)
		appLimited = float64(u.inflightByt+u.backlogByt+ackedBytes) <
			u.cwnd/2
		pktDelivered = b.delivered
		if !b.lastAckAt.IsZero() && now.After(b.lastAckAt) {
			sample = float64(ackedWire) /
				now.Sub(b.lastAckAt).Seconds()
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

	roundStart := false
	if ackedWire > 0 {
		// ACK aggregation allowance: bytes beyond what the
		// estimate predicts over the ACK interval, EWMA
		// decayed and capped at one BDP.
		if b.bw > 0 && !b.lastAckAt.IsZero() && now.After(b.lastAckAt) {
			expected := b.bw * now.Sub(b.lastAckAt).Seconds()
			extra := float64(ackedWire) - expected
			if extra < 0 {
				extra = 0
			}
			b.extraAcked = 0.75*b.extraAcked + 0.25*extra
			if bdp := u.bbrBDPLocked(now); bdp > 0 &&
				b.extraAcked > bdp {
				b.extraAcked = bdp
			}
		}
		b.delivered += ackedWire
		b.deliveredAt = now
		b.lastAckAt = now
		if pktDelivered >= b.nextRoundDelivered {
			b.round++
			b.nextRoundDelivered = b.delivered
			roundStart = true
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
	if b.started && haveSample && !appLimited && sample > 0 &&
		b.bw > 0 && sample < b.bw/4 && rtt > 0 &&
		u.minRTT > 0 && rtt > 2*u.minRTT {
		b.filter = nil
	}
	if haveSample && !appLimited && sample > 0 &&
		!math.IsNaN(sample) && !math.IsInf(sample, 0) {
		if u.ceiling > 0 && sample > u.ceiling {
			sample = u.ceiling
		}
		// Windowed maximum over the last ten rounds: keep
		// the best sample per round, drop rounds that fell
		// out of the window, and take the maximum. Lower
		// samples (drain pacing, aggregation gaps) do not
		// drag the estimate down inside the window.
		if n := len(b.filter); n > 0 &&
			b.filter[n-1].round == b.round {
			if sample > b.filter[n-1].bw {
				b.filter[n-1].bw = sample
			}
		} else {
			b.filter = append(b.filter,
				bbrBwSample{round: b.round, bw: sample})
		}
		kept := b.filter[:0]
		bw := 0.0
		for _, s := range b.filter {
			if s.round > b.round-bbrBwWindow {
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

	// PROBE_RTT entry: the minRTT filter expired and this
	// batch is real delivery, not app-limited idle trickle.
	// Inflight already at or below four packets measures a
	// queue-free RTT without the cap, so it only refreshes
	// the filter.
	if expired && ackedWire > 0 && !appLimited &&
		b.mode != bbrProbeRTT {
		if u.inflightByt > 4*bbrMSS {
			b.probeRTTPrev = b.mode
			b.mode = bbrProbeRTT
			b.probeRTTUntil = now.Add(bbrProbeRTTTime)
		}
		b.probeRTTPending = false
	} else if rtt > 0 && u.inflightByt <= 4*bbrMSS {
		// A queue-free sample refreshed the filter.
		b.probeRTTPending = false
	}

	switch b.mode {
	case bbrStartup:
		// Full-bandwidth detection counts only rounds
		// with a real delivery sample: app-limited rounds
		// measure demand, so their lack of growth says
		// nothing about the path.
		if roundStart && !appLimited && haveSample {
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
				b.cycleIdx = 0
				b.cycleAt = now
			}
		}
	case bbrProbeBW:
		minRTT := u.ccMinRTTAtLocked(now)
		if minRTT <= 0 {
			minRTT = u.minRTT
		}
		if ackedWire > 0 && !appLimited && minRTT > 0 &&
			now.Sub(b.cycleAt) >= minRTT &&
			(roundStart || now.Sub(b.cycleAt) >= 2*minRTT) {
			b.cycleIdx = (b.cycleIdx + 1) % len(bbrProbeBWGains)
			b.cycleAt = now
		}
	case bbrProbeRTT:
		// Exit after the probe interval once an ACK has
		// clocked through it and inflight has drained to
		// the cap, or after a bounded overrun if loss
		// keeps inflight above the cap.
		if !now.Before(b.probeRTTUntil) && ackedWire > 0 &&
			(u.inflightByt <= 4*bbrMSS ||
				now.Sub(b.probeRTTUntil) >= time.Second) {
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
	// PROBE_RTT.
	if cap := u.bbrInflightCapLocked(now); cap > 0 {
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

// ackNeedRateLocked is the ACK datagram rate the current
// receive rate needs: one worst-case ACK per two full
// packets received, with half again of headroom.
func (u *udpSession) ackNeedRateLocked(now time.Time) float64 {
	return u.recvRateLocked(now) / (2 * udpMaxChunk) *
		ackDatagramBytes * 1.5
}

// exemptBudgetRateLocked is the aggregate pacing-exempt
// refill rate: the exempt share of the pacing rate, floored
// by the ACK need at the current receive rate. Without the
// floor, a collapsed upload estimate starves ACKs for a
// fast download and the peer's window stalls.
func (u *udpSession) exemptBudgetRateLocked(rate float64,
	now time.Time) float64 {
	budget := ccBudgetRate(rate)
	if need := u.ackNeedRateLocked(now); need > budget {
		budget = need
	}
	return budget
}
