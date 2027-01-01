package main

import (
	"math"
	"time"
)

// BBR congestion control for SPECTER_UDP_CC=delay, following
// draft-ietf-ccwg-bbr. The model is two estimates: the bottleneck
// bandwidth (max-filtered delivery rate over the last 10 rounds)
// and the propagation delay (windowed minimum RTT, 10s expiry).
// Pacing runs at a mode-dependent gain times the bandwidth
// estimate; the inflight cap is twice the estimated BDP plus an
// ACK-aggregation allowance. Loss does not shrink either estimate:
// random loss says nothing about bottleneck rate, and queue
// formation is bounded by pacing at the measured rate instead of
// by reacting to RTT inflation after the fact.
//
// Units: the bandwidth estimate, pacing, and the BDP are wire
// bytes (datagram length including prefix and padding), matching
// what the bottleneck actually carries. Session inflight and cwnd
// accounting counts payload bytes, so wire targets are scaled to
// payload by udpDataMax/udpMaxDatagram (the payload fraction of a
// maximum-size datagram) where they meet that accounting. Small
// datagrams carry proportionally more overhead than the scale
// assumes; pacing, which charges exact wire length, is the primary
// queue bound, and the cap is the backstop.

type bbrMode int

const (
	bbrStartup bbrMode = iota
	bbrDrain
	bbrProbeBW
	bbrProbeRTT
)

const (
	// bbrMSS is the wire size of a maximum datagram. The minimum
	// window and the PROBE_RTT cap are 4 MSS of wire bytes, which
	// scales to ccMinInflight payload bytes.
	bbrMSS = udpMaxDatagram
	// bbrCwndGain bounds inflight to this multiple of the BDP.
	bbrCwndGain = 2.0
	// bbrStartupGain is 2/ln(2): pacing doubles the delivered
	// rate each round while capacity is unproven.
	bbrStartupGain = 2.89
	bbrDrainGain   = 1.0 / bbrStartupGain
	// bbrBWFilterRounds is the max-filter window for the
	// bandwidth estimate, in rounds.
	bbrBWFilterRounds = 10
	// bbrMinRTTWindow is the propagation-delay filter expiry.
	// A baseline older than this enters PROBE_RTT to re-measure.
	bbrMinRTTWindow = 10 * time.Second
	// bbrProbeRTTDuration is how long PROBE_RTT caps inflight
	// at 4 MSS while it samples the propagation delay.
	bbrProbeRTTDuration = 200 * time.Millisecond
	// bbrFullBWThreshold and bbrFullBWRounds exit STARTUP: the
	// estimate grew by less than 25% for 3 consecutive rounds.
	bbrFullBWThreshold = 1.25
	bbrFullBWRounds    = 3
)

// bbrProbeBWGains is the PROBE_BW pacing-gain cycle, one phase
// per round: probe up, drain the queue the probe may have
// formed, then cruise at the estimate.
var bbrProbeBWGains = [8]float64{1.25, 0.75, 1, 1, 1, 1, 1, 1}

type bbrState struct {
	mode bbrMode
	// bw is the max-filtered bottleneck bandwidth, wire bytes/s.
	// estRate mirrors it for the writer hint and rate floors.
	bw float64
	// bwFilter holds the maximum delivery-rate sample of each of
	// the last bbrBWFilterRounds rounds, by round index.
	bwFilter [bbrBWFilterRounds]float64
	round    uint64
	// roundMax is the largest non-app-limited sample this round.
	roundMax float64
	// nextRoundDelivered is the delivered count at the start of
	// the current round. An ACK for a packet whose snapshot is
	// at or past it was sent after the round began and ends it.
	nextRoundDelivered int64
	// delivered is the cumulative acked wire bytes, and
	// deliveredAt when it last advanced. Packet snapshots of
	// both at first send make each ACK a delivery-rate sample.
	delivered   int64
	deliveredAt time.Time
	// fullBW is the bandwidth level STARTUP growth is measured
	// against; fullBWCount counts rounds without 25% growth.
	fullBW        float64
	fullBWCount   int
	fullBWReached bool
	// cycleIdx is the PROBE_BW gain phase.
	cycleIdx int
	// extraAcked is the ACK-aggregation allowance added to the
	// inflight target: bunched ACKs clock out bursts, and the
	// target must hold the burst the aggregation creates or
	// delivery oscillates below the estimate.
	extraAcked  float64
	lastAckAt   time.Time
	probeUntil  time.Time
	probeStart  time.Time
	priorMode   bbrMode
	idleProbe   bool
	probeSample bool
}

// bbrAdopt folds a rate estimate set outside BBR (a migration
// carry-over, or a preset in tests) into the state as the current
// bandwidth, so pacing and caps run from it until samples replace
// it. A zero estimate with a live bandwidth re-mirrors instead.
func (s *udpSession) bbrAdopt() {
	if s.bbr.bw <= 0 && s.estRate > 0 {
		s.bbr.bw = s.estRate
		s.bbr.bwFilter[s.bbr.round%bbrBWFilterRounds] = s.estRate
		if s.bbr.roundMax < s.estRate {
			s.bbr.roundMax = s.estRate
		}
	}
	if s.estRate <= 0 && s.bbr.bw > 0 {
		s.estRate = s.bbr.bw
	}
}

// bbrReset clears the controller for a new path, optionally
// carrying a measured bandwidth ceiling over as the seed.
func (s *udpSession) bbrReset(carryBW float64) {
	s.bbr = bbrState{bw: carryBW}
	if carryBW > 0 {
		s.bbr.bwFilter[0] = carryBW
		s.bbr.roundMax = carryBW
	}
}

func (s *udpSession) bbrPacingGain() float64 {
	switch s.bbr.mode {
	case bbrStartup:
		return bbrStartupGain
	case bbrDrain:
		return bbrDrainGain
	case bbrProbeBW:
		return bbrProbeBWGains[s.bbr.cycleIdx%len(bbrProbeBWGains)]
	default: // PROBE_RTT paces at the estimate; the cap binds.
		return 1
	}
}

// bbrBDP is the estimated bandwidth-delay product, wire bytes.
func (s *udpSession) bbrBDP() float64 {
	if s.bbr.bw <= 0 || s.minRTT <= 0 {
		return 0
	}
	return s.bbr.bw * s.minRTT.Seconds()
}

// bbrCwndTargetWire is the inflight target in wire bytes, or 0
// while no estimate exists to size it from.
func (s *udpSession) bbrCwndTargetWire() float64 {
	if s.bbr.mode == bbrProbeRTT {
		return 4 * bbrMSS
	}
	bdp := s.bbrBDP()
	if bdp <= 0 {
		return 0
	}
	target := bbrCwndGain*bdp + s.bbr.extraAcked
	if target < 4*bbrMSS {
		target = 4 * bbrMSS
	}
	// The wire target caps at the wire equivalent of the
	// payload inflight ceiling, so cwnd, the inflight cap,
	// and the sender hard cap describe one window.
	if maxWire := float64(2<<20) * udpMaxDatagram / udpDataMax; target > maxWire {
		target = maxWire
	}
	return target
}

// wireToPayload scales a wire-byte target into the payload-byte
// accounting inflight and cwnd use.
func wireToPayload(wire float64) float64 {
	return wire * udpDataMax / udpMaxDatagram
}

// bbrInflightCap bounds payload bytes in flight. Before the first
// sample it is a bounded slow-start window, so the first bulk
// transfer cannot flood a slow link before delivery is measured.
func (s *udpSession) bbrInflightCap() int {
	s.bbrAdopt()
	if s.bbr.mode == bbrProbeRTT {
		return ccMinInflight
	}
	target := s.bbrCwndTargetWire()
	if target <= 0 {
		return 32 << 10
	}
	capF := wireToPayload(target)
	if capF > 2<<20 {
		return 2 << 20
	}
	cap := int(capF)
	if cap < ccMinInflight {
		cap = ccMinInflight
	}
	return cap
}

// ccInflightCap is the stateless form of the inflight cap for a
// given estimate: twice the BDP scaled to payload bytes, floored
// at the minimum window. srtt is not an input to the bound; the
// cwnd gain and the aggregation allowance absorb ACK spacing.
func ccInflightCap(estRate float64, minRTT, srtt time.Duration) int {
	if estRate <= 0 || minRTT <= 0 {
		return 32 << 10
	}
	capF := wireToPayload(bbrCwndGain * estRate * minRTT.Seconds())
	if capF > 2<<20 {
		return 2 << 20
	}
	cap := int(capF)
	if cap < ccMinInflight {
		cap = ccMinInflight
	}
	return cap
}

// bbrEnterProbeRTT caps inflight at 4 MSS to sample the
// propagation delay without a standing queue. idle marks a
// post-idle re-measure, which exits on the first fresh sample
// instead of holding the cap for the full probe duration.
func (s *udpSession) bbrEnterProbeRTT(now time.Time, idle bool) {
	if s.bbr.mode != bbrProbeRTT {
		s.bbr.priorMode = s.bbr.mode
	}
	s.bbr.mode = bbrProbeRTT
	s.bbr.probeStart = now
	// The probe holds for at least one propagation round:
	// on a long path a fixed 200ms can end before any
	// packet sent into the capped window is acknowledged,
	// and the exit then rests on a pre-probe sample.
	dur := bbrProbeRTTDuration
	if s.minRTT > dur {
		dur = s.minRTT
	}
	s.bbr.probeUntil = now.Add(dur)
	s.bbr.idleProbe = idle
	s.bbr.probeSample = false
}

// bbrMaybeProbeRTT enters PROBE_RTT when the propagation-delay
// baseline has expired under traffic.
func (s *udpSession) bbrMaybeProbeRTT(now time.Time) {
	if !cfg.udpCCDelay || s.bbr.mode == bbrProbeRTT {
		return
	}
	s.bbrAdopt()
	if s.bbr.bw <= 0 || s.minRTT <= 0 || s.minRTTAt.IsZero() {
		return
	}
	if now.Sub(s.minRTTAt) > bbrMinRTTWindow {
		s.bbrEnterProbeRTT(now, false)
	}
}

// bbrOnRTTSample folds one valid RTT sample into the baseline
// and the PROBE_RTT state machine. Actor goroutine only.
func (s *udpSession) bbrOnRTTSample(now time.Time, sample time.Duration, echoPkt *udpPkt) {
	if s.minRTT > 0 && s.minRTTAt.IsZero() {
		// A baseline set outside the sample path starts its
		// expiry clock at the first sample that sees it.
		s.minRTTAt = now
	}
	s.bbrMaybeProbeRTT(now)
	if s.bbr.mode == bbrProbeRTT {
		// The re-measure sample must come from a packet sent
		// into the capped window; a packet queued before the
		// probe measures the old queue, not the path. A packet
		// without a snapshot (constructed outside markSent)
		// carries no such evidence either way and counts.
		fresh := echoPkt == nil || echoPkt.bbrFirstSent.IsZero() ||
			!echoPkt.bbrFirstSent.Before(s.bbr.probeStart)
		if fresh {
			s.bbr.probeSample = true
		}
		expired := s.minRTTAt.IsZero() ||
			now.Sub(s.minRTTAt) > bbrMinRTTWindow
		if fresh && expired {
			// The expired baseline is replaced by the probe
			// measurement, higher or lower: it is the path
			// now, sampled with at most 4 MSS in flight.
			s.minRTT = sample
			s.minRTTAt = now
		} else if sample < s.minRTT || s.minRTT <= 0 {
			s.minRTT = sample
			s.minRTTAt = now
		}
		done := s.bbr.probeSample &&
			(s.bbr.idleProbe || !now.Before(s.bbr.probeUntil))
		if !done && now.Sub(s.bbr.probeStart) > time.Second {
			// No usable sample arrived (Karn suppression,
			// loss in the capped flight, a stalled ACK
			// clock): holding the cap past this point
			// stalls the session to protect a baseline
			// nobody can measure. Exit without claiming
			// a fresh baseline: the expiry clock is set
			// half a window back, so the path is probed
			// again in half a window instead of either
			// immediately re-entering the cap or waiting
			// a full window on an unmeasured baseline.
			done = true
			s.minRTTAt = now.Add(-bbrMinRTTWindow / 2)
		}
		if done {
			idle := s.bbr.idleProbe
			s.bbr.mode = s.bbr.priorMode
			if s.bbr.fullBWReached && s.bbr.mode == bbrStartup {
				s.bbr.mode = bbrProbeBW
			}
			if idle && s.bbr.mode == bbrProbeBW {
				// Resume through the drain phase: the
				// retained estimate describes the path
				// before the gap, and one round paced
				// below it lets fresh samples replace
				// it before a probe-up round spends it.
				s.bbr.cycleIdx = 1
			}
			s.bbr.idleProbe = false
			s.bbr.probeSample = false
		}
		return
	}
	if nv := ccMinRTTUpdate(s.minRTT, sample, now.Sub(s.minRTTAt)); nv != s.minRTT {
		rising := nv > s.minRTT && s.minRTT > 0
		s.minRTT = nv
		if !rising {
			s.minRTTAt = now
		}
		// A baseline rising toward a longer path keeps its stale
		// timestamp, so expiry still enters PROBE_RTT and the
		// probe measurement settles it.
	} else if sample <= s.minRTT {
		s.minRTTAt = now
	}
}

// bbrWireLen is the wire length a packet contributes to the
// delivery sample: its datagram length, or the padded length its
// payload would seal to for a packet constructed without one.
func bbrWireLen(pkt *udpPkt) int {
	if len(pkt.wire) > 0 {
		return len(pkt.wire)
	}
	return paddedWireLen(24 + len(pkt.data))
}

// bbrOnAck processes one ACK batch that acked ackedPkts
// (ackedWire wire bytes total): delivery-rate sample, filter and
// round advance, mode transitions, aggregation allowance, and
// the cwnd target. Actor goroutine only.
func (s *udpSession) bbrOnAck(now time.Time, ackedPkts []*udpPkt, ackedWire int) {
	s.bbrAdopt()
	b := &s.bbr
	b.delivered += int64(ackedWire)
	// Delivery sample from the acked packet that proves the
	// highest rate: bytes delivered since its snapshot over the
	// longer of the ACK-clock interval and its send span. The
	// interval floor bounds a bunched ACK burst's spacing
	// artifact; the configured ceiling bounds the sample itself.
	sample := 0.0
	var samplePkt *udpPkt
	for _, pkt := range ackedPkts {
		deliveredAt := pkt.bbrDeliveredAt
		firstSent := pkt.bbrFirstSent
		if firstSent.IsZero() {
			firstSent = pkt.sentAt
		}
		if deliveredAt.IsZero() {
			// No ACK had landed when this packet was sent:
			// delivery is measured from its own send, which
			// is what seeds the estimate from the first ACK
			// batch at batch size over RTT.
			deliveredAt = firstSent
		}
		interval := now.Sub(deliveredAt)
		if span := pkt.sentAt.Sub(firstSent); span > interval {
			interval = span
		}
		if interval < time.Millisecond {
			interval = time.Millisecond
		}
		delta := b.delivered - pkt.bbrDelivered
		if delta <= 0 {
			continue
		}
		if v := float64(delta) / interval.Seconds(); v > sample {
			sample = v
			samplePkt = pkt
		}
	}
	if ceiling := cfg.udpMbps * 1e6 / 8; ceiling > 0 && sample > ceiling {
		sample = ceiling
	}
	// App-limited delivery measures demand, not capacity: little
	// was in flight or queued behind the acked batch, so the
	// sample must not enter the max filter (where it would hold
	// the estimate at the demand rate) nor seed it. A batch of
	// at least a minimum window is proven volume on its own. A
	// sample whose interval spans an idle gap before its packet
	// was sent is diluted the same way and likewise excluded;
	// the next ACK samples the resumed delivery cleanly.
	behind := s.inflight + len(s.sendBuf)
	if s.mux != nil {
		// Demand queued in the writer is demand behind
		// this delivery even when the actor feed gate
		// holds it out of the send buffer: judging
		// app-limited from the send buffer alone marks
		// a bulk download app-limited whenever the
		// rate-sized writer batch is small, its samples
		// never enter the filter, and the estimate that
		// sizes the batch can never rise.
		behind += s.mux.writer.queuedDataBytes()
	}
	appLimited := behind < ccMinInflight/2 && ackedWire < 4*bbrMSS
	// Delivery clocked by the PROBE_RTT cap measures the
	// cap, not the path. Samples from packets sent into
	// the capped window (and any sample landing while the
	// cap stands) stay out of the bandwidth filter and do
	// not rotate it: at a short RTT the probe spans many
	// rounds, and rotating each one overwrites the whole
	// filter with probe-rate samples.
	probeSample := b.mode == bbrProbeRTT ||
		(samplePkt != nil && samplePkt.bbrProbe)
	if probeSample {
		appLimited = true
	}
	if samplePkt != nil && !samplePkt.bbrDeliveredAt.IsZero() &&
		!samplePkt.bbrFirstSent.IsZero() {
		gap := samplePkt.bbrFirstSent.Sub(samplePkt.bbrDeliveredAt)
		limit := s.minRTT
		if s.srtt > limit {
			limit = s.srtt
		}
		if limit > 0 && gap > 4*limit && behind < ccMinInflight {
			appLimited = true
		}
	}
	// ACK aggregation allowance: delivery above what the
	// estimate predicts for the ACK spacing is aggregation
	// surplus. The EWMA tracks it, bounded by the BDP, and it
	// decays when ACKs clock at or below the estimate.
	if b.bw > 0 && !b.lastAckAt.IsZero() && !appLimited {
		dt := now.Sub(b.lastAckAt)
		if s.minRTT > 0 && dt > s.minRTT {
			dt = s.minRTT
		}
		surplus := float64(ackedWire) - b.bw*dt.Seconds()
		bound := s.bbrBDP()
		if bound < 4*bbrMSS {
			bound = 4 * bbrMSS
		}
		if surplus > 0 {
			if surplus > bound {
				surplus = bound
			}
			b.extraAcked += (surplus - b.extraAcked) * 0.25
		} else {
			b.extraAcked *= 0.9
		}
		if b.extraAcked > bound {
			b.extraAcked = bound
		}
		if b.extraAcked < 0 {
			b.extraAcked = 0
		}
	}
	b.lastAckAt = now
	b.deliveredAt = now
	if sample > 0 && !appLimited {
		s.lastSample = sample
		s.lastSampleAt = now
		// Bottleneck collapse: delivery far below the
		// estimate with RTT far above the propagation
		// baseline means the path shrank under a standing
		// queue. The ten-round max filter would otherwise
		// hold the old rate for ten queue-inflated rounds,
		// pacing into the queue the whole time. Expire the
		// filter so the estimate follows measured delivery;
		// ordinary jitter and cross traffic do not combine
		// a fourfold rate drop with a doubled RTT.
		// One small ACK batch cannot prove collapse: its
		// sample spans one packet over a round trip
		// whatever the path rate, and expiring the filter
		// on it dumps the estimate to that artifact. The
		// batch must carry at least a minimum window of
		// delivered bytes behind a standing backlog.
		if b.bw > 0 && sample < b.bw/4 && s.minRTT > 0 &&
			s.srtt > 2*s.minRTT && ackedWire >= 4*bbrMSS &&
			behind >= ccMinInflight {
			b.bwFilter = [bbrBWFilterRounds]float64{}
			b.roundMax = 0
			b.bw = sample
		}
		if sample > b.roundMax {
			b.roundMax = sample
		}
		if sample > b.bw {
			b.bw = sample
			s.estPeakAt = now
		}
	}
	// Round advance: an acked packet sent after the round began
	// ends it. A round with no usable sample (app-limited
	// throughout) does not rotate the filter or the gain cycle:
	// demand-shaped rounds must not expire a proven estimate.
	roundEnded := false
	for _, pkt := range ackedPkts {
		if pkt.bbrDelivered >= b.nextRoundDelivered &&
			!pkt.bbrFirstSent.IsZero() {
			roundEnded = true
			break
		}
	}
	if roundEnded {
		b.nextRoundDelivered = b.delivered
		if b.roundMax > 0 {
			b.bwFilter[b.round%bbrBWFilterRounds] = b.roundMax
			b.round++
			b.roundMax = 0
			bw := 0.0
			for _, v := range b.bwFilter {
				if v > bw {
					bw = v
				}
			}
			b.bw = bw
			s.bbrRoundEnd(now)
		}
	}
	// DRAIN exits once the queue STARTUP built has emptied to
	// the BDP; inflight is payload accounting, scaled to wire.
	if b.mode == bbrDrain {
		inflightWire := float64(s.inflight) * udpMaxDatagram / udpDataMax
		if inflightWire <= s.bbrBDP() {
			b.mode = bbrProbeBW
			b.cycleIdx = 0
		}
	}
	s.estRate = b.bw
	if target := s.bbrCwndTargetWire(); target > 0 {
		cwnd := wireToPayload(target)
		if cwnd < ccMinInflight {
			cwnd = ccMinInflight
		}
		if cwnd > 2<<20 {
			cwnd = 2 << 20
		}
		// An app-limited or probe-capped ACK carries no
		// evidence the window should shrink: dumping
		// cwnd to the model target on such an ACK (the
		// probe target is 4 MSS) leaves the next bulk
		// flight window-capped below the delivery the
		// estimate already proved, and its samples read
		// app-limited in turn. The inflight cap still
		// bounds the wire while the probe stands.
		if appLimited && b.mode != bbrProbeRTT && s.cwnd > cwnd {
			cwnd = s.cwnd
			if cwnd > 2<<20 {
				cwnd = 2 << 20
			}
		}
		s.cwnd = cwnd
	}
	s.publishRateHint()
}

// bbrRoundEnd runs the per-round mode logic after the filter
// rotates: STARTUP full-bandwidth detection and the PROBE_BW
// gain cycle.
func (s *udpSession) bbrRoundEnd(now time.Time) {
	b := &s.bbr
	switch b.mode {
	case bbrStartup:
		if b.bw >= b.fullBW*bbrFullBWThreshold {
			b.fullBW = b.bw
			b.fullBWCount = 0
		} else {
			b.fullBWCount++
			if b.fullBWCount >= bbrFullBWRounds {
				b.fullBWReached = true
				b.mode = bbrDrain
				// An empty pipe needs no drain round.
				inflightWire := float64(s.inflight) *
					udpMaxDatagram / udpDataMax
				if inflightWire <= s.bbrBDP() {
					b.mode = bbrProbeBW
					b.cycleIdx = 0
				}
			}
		}
	case bbrProbeBW:
		b.cycleIdx = (b.cycleIdx + 1) % len(bbrProbeBWGains)
	}
}

// noteRecvWire folds one accepted inbound datagram into the
// receive-rate estimate that floors the exempt refill, so an
// upload-only flow's ACK stream always clocks: the ACKs owed
// for received data must not wait on a download estimate that
// upload traffic never raises.
func (s *udpSession) noteRecvWire(n int, now time.Time) {
	s.recvLast = now
	if s.recvWinStart.IsZero() {
		s.recvWinStart = now
	}
	s.recvWinBytes += n
	elapsed := now.Sub(s.recvWinStart)
	// The rate is measured over an aggregation window,
	// not per datagram: arrivals are bursty (a flight
	// lands together, then a round-trip gap), and a
	// per-datagram EWMA weights the gap sample by the
	// whole gap while the burst samples carry almost no
	// weight, collapsing the estimate toward one packet
	// per gap however fast the burst delivered. Bytes
	// over elapsed window time measures the burst and
	// the gap together.
	if elapsed < 10*time.Millisecond && s.recvWinBytes < 32<<10 {
		return
	}
	if elapsed <= 0 {
		elapsed = time.Millisecond
	}
	inst := float64(s.recvWinBytes) / elapsed.Seconds()
	if ceiling := cfg.udpMbps * 1e6 / 8; ceiling > 0 && inst > ceiling {
		inst = ceiling
	}
	alpha := 1 - math.Exp(-elapsed.Seconds()/0.25)
	if s.recvRate <= 0 {
		alpha = 1
	}
	s.recvRate += (inst - s.recvRate) * alpha
	s.recvWinBytes = 0
	s.recvWinStart = now
	if s.mux != nil {
		// Publish for grant sizing: the inbound window
		// a stream is granted should follow the proven
		// inbound rate, not the outbound estimate.
		s.mux.recvHint.Store(int64(s.recvRate))
	}
}

// ackRefillFloor is the exempt refill rate that keeps the ACK
// stream for the current receive rate clocking: one ACK
// datagram (192 wire bytes, padded) per two maximum-size data
// packets received, with half again headroom. The estimate
// decays with silence so a finished upload does not hold the
// refill open.
func (s *udpSession) ackRefillFloor(now time.Time) float64 {
	if s.recvRate <= 0 || s.recvLast.IsZero() {
		return 0
	}
	age := now.Sub(s.recvLast).Seconds()
	rate := s.recvRate
	// While an ACK is owed, silence is the stall the
	// floor exists to break, not evidence the upload
	// ended: decaying the floor during the wait lowers
	// the refill that would release the ACK, and the
	// sender stays ACK-clocked at the decayed rate.
	if age > 0 && !s.ackWaiting && s.ackCount == 0 {
		rate *= math.Exp(-age)
	}
	return rate / (2 * udpDataMax) * 192 * 1.5
}
