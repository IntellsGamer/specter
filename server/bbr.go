package main

import (
	crand "crypto/rand"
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
	// bbrMinWindow floors the inflight target outside
	// PROBE_RTT: a four-packet window on a fast path
	// cannot generate duplicate ACKs for loss recovery.
	bbrMinWindow = 32 * bbrMSS
	// bbrRTTFloor floors RTT for BDP sizing.
	bbrRTTFloor = 5 * time.Millisecond
	// bbrFilterMinAge keeps a filter sample at least
	// this long against millisecond-round expiry.
	bbrFilterMinAge = 100 * time.Millisecond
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
	bwFilter   [bbrBWFilterRounds]float64
	bwFilterAt [bbrBWFilterRounds]time.Time
	round      uint64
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
	// cycleIdx is the PROBE_BW gain phase, cycleAt when
	// the phase began, and cycleSeeded whether the phase
	// has been randomized for this controller: flows
	// that start together otherwise probe and drain in
	// lockstep and synchronize their queues.
	cycleIdx    int
	cycleAt     time.Time
	cycleSeeded bool
	// collapseCount counts consecutive batches meeting
	// the bottleneck-collapse test; the filter expires
	// only on the second, so one jittered batch cannot
	// discard the estimate.
	collapseCount int
	// highRTTSince is when RTT samples started standing
	// far above the propagation baseline, for the
	// sustained-queue drain below. highRTTRounds counts
	// consecutive rounds with RTT far above the
	// baseline and delivery below the estimate, the
	// standing-queue signature that caps the filter.
	highRTTSince  time.Time
	highRTTRounds int
	// minRTTConfirms counts near-baseline confirmations
	// of the standing baseline value. Confirmation
	// extends the filter once; after that it expires
	// into PROBE_RTT on schedule, so a baseline set
	// above the true propagation delay cannot be
	// confirmed forever by queue-inflated samples.
	minRTTConfirms int
	// capLimitedSince is when the current receive-window
	// cap episode began, and capLimitedHighRTT whether
	// samples during it ran far above the baseline. The
	// end of a sustained episode re-enters STARTUP: the
	// estimate was frozen or seeded at the cap while
	// the path may have had far more capacity.
	// lastStartupAt bounds STARTUP re-entry.
	capLimitedSince   time.Time
	capLimitedHighRTT bool
	lastStartupAt     time.Time
	// lastEarlyProbeAt bounds early PROBE_RTT entry
	// for a lengthened route to once per baseline
	// window, so a standing cross-traffic queue does
	// not pay the probe cap every second.
	lastEarlyProbeAt time.Time
	// roundDelivered and roundAt anchor the current
	// round's delivered count and start, so a sample
	// can be bounded by the round's average delivery
	// rate instead of one compressed ACK batch.
	roundDelivered int64
	roundAt        time.Time
	// lastRTTSample is the freshest RTT sample and when
	// it landed; the collapse test reads it beside the
	// smoothed RTT, whose lag hides a fresh queue.
	lastRTTSample   time.Duration
	lastRTTSampleAt time.Time
	// extraAcked is the ACK-aggregation allowance added to the
	// inflight target: bunched ACKs clock out bursts, and the
	// target must hold the burst the aggregation creates or
	// delivery oscillates below the estimate.
	extraAcked float64
	lastAckAt  time.Time
	probeUntil time.Time
	probeStart time.Time
	priorMode  bbrMode
	idleProbe  bool
	// probeMinRTT is the smallest drained RTT sample
	// from a packet sent into the PROBE_RTT cap. It
	// becomes the baseline only at probe exit, so a
	// queue-inflated sample from the pre-probe flight
	// cannot re-base the filter and a later drained
	// sample can still undercut an earlier one.
	probeMinRTT time.Duration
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
	default:
		// PROBE_RTT paces at half the estimate. The
		// 4-MSS cap alone does not drain the queue on
		// a slow link, where the cap exceeds the BDP
		// and ACK-clocked refills hold the queue at
		// the cap for the whole probe; pacing below
		// the estimate sheds it so the drained sample
		// measures propagation, not the cap.
		return 0.5
	}
}

// bbrBDP is the estimated bandwidth-delay product, wire bytes.
func (s *udpSession) bbrBDP() float64 {
	if s.bbr.bw <= 0 || s.minRTT <= 0 {
		return 0
	}
	rtt := s.minRTT
	if rtt < bbrRTTFloor {
		rtt = bbrRTTFloor
	}
	return s.bbr.bw * rtt.Seconds()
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
	if target < bbrMinWindow {
		target = bbrMinWindow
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

// bbrEnterProbeBW enters PROBE_BW. The first entry picks
// a random gain phase so flows that start together do not
// probe and drain in lockstep; later entries keep the
// standing phase unless probeFirst asks for the probe-up
// phase directly.
func (s *udpSession) bbrEnterProbeBW(now time.Time, probeFirst bool) {
	s.bbr.mode = bbrProbeBW
	s.bbr.cycleAt = now
	if !s.bbr.cycleSeeded {
		s.bbr.cycleSeeded = true
		var b [1]byte
		if _, err := crand.Read(b[:]); err == nil {
			s.bbr.cycleIdx = int(b[0]) % len(bbrProbeBWGains)
		} else {
			s.bbr.cycleIdx = int(now.UnixNano()) %
				len(bbrProbeBWGains)
			if s.bbr.cycleIdx < 0 {
				s.bbr.cycleIdx = -s.bbr.cycleIdx
			}
		}
	} else if probeFirst {
		s.bbr.cycleIdx = 0
	}
}

// bbrEnterProbeRTT caps inflight at 4 MSS to sample the
// propagation delay without a standing queue. idle marks a
// post-idle re-measure, which exits on the first drained
// sample instead of holding the cap for the full probe
// duration. Exit waits for a drained sample from a packet
// sent into the cap, at least the probe duration in; a
// bounded overrun exits without a measurement rather than
// holding the cap for a baseline nobody can sample.
func (s *udpSession) bbrEnterProbeRTT(now time.Time, idle bool) {
	if s.bbr.mode != bbrProbeRTT {
		s.bbr.priorMode = s.bbr.mode
	}
	s.bbr.mode = bbrProbeRTT
	s.bbr.probeStart = now
	s.bbr.probeUntil = now.Add(bbrProbeRTTDuration)
	s.bbr.idleProbe = idle
	s.bbr.probeMinRTT = 0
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
	s.bbr.lastRTTSample = sample
	s.bbr.lastRTTSampleAt = now
	// Confirmation band: a sample near the baseline in
	// the second half of the filter window confirms it
	// still describes the path, so steady traffic does
	// not pay a PROBE_RTT stall every window for a
	// baseline it keeps confirming. A lengthened or
	// queue-inflated path stops confirming and the
	// filter expires into the probe. An expired filter
	// with a drained sample near the baseline confirms
	// the same way instead of probing.
	if s.bbr.mode != bbrProbeRTT && s.minRTT > 0 &&
		!s.minRTTAt.IsZero() && sample >= s.minRTT &&
		s.bbr.minRTTConfirms < 1 {
		age := now.Sub(s.minRTTAt)
		switch {
		case age > bbrMinRTTWindow/2 &&
			age <= bbrMinRTTWindow &&
			sample <= s.minRTT+s.minRTT/8:
			s.minRTTAt = now
			s.bbr.minRTTConfirms++
		case age > bbrMinRTTWindow &&
			s.inflight <= ccMinInflight &&
			sample <= s.minRTT+s.minRTT/4:
			s.minRTTAt = now
			s.bbr.minRTTConfirms++
		}
	}
	s.bbrMaybeProbeRTT(now)
	if s.bbr.mode == bbrProbeRTT {
		// The re-measure sample must come from a packet
		// sent into the capped window and land while
		// inflight stands drained to the cap: a packet
		// queued before the probe, or one acked while
		// the pre-probe flight still stands in queue,
		// measures that queue, not the path. A packet
		// without a snapshot (constructed outside
		// markSent) carries no send-time evidence and
		// counts when drained. The smallest drained
		// sample over the probe becomes the baseline
		// at exit, higher or lower.
		fresh := echoPkt == nil || echoPkt.bbrFirstSent.IsZero() ||
			!echoPkt.bbrFirstSent.Before(s.bbr.probeStart)
		drained := s.inflight <= ccMinInflight
		if fresh && drained &&
			(s.bbr.probeMinRTT <= 0 ||
				sample < s.bbr.probeMinRTT) {
			s.bbr.probeMinRTT = sample
		}
		done := s.bbr.probeMinRTT > 0 &&
			(s.bbr.idleProbe || !now.Before(s.bbr.probeUntil))
		overrun := 2*s.minRTT + 3*bbrProbeRTTDuration
		if overrun < time.Second {
			overrun = time.Second
		}
		if !done && now.Sub(s.bbr.probeStart) > overrun {
			// No drained sample arrived (Karn
			// suppression, loss in the capped
			// flight, a stalled ACK clock):
			// holding the cap past this point
			// stalls the session to protect a
			// baseline nobody can measure. Exit
			// without claiming a fresh baseline:
			// the expiry clock is set half a
			// window back, so the path is probed
			// again in half a window instead of
			// either immediately re-entering the
			// cap or waiting a full window on an
			// unmeasured baseline. A drained
			// sample that did land still applies.
			done = true
			if s.bbr.probeMinRTT <= 0 {
				s.minRTTAt = now.Add(-bbrMinRTTWindow / 2)
			}
		}
		if done {
			if s.bbr.probeMinRTT > 0 {
				s.minRTT = s.bbr.probeMinRTT
				s.minRTTAt = now
				s.bbr.probeMinRTT = 0
				s.bbr.minRTTConfirms = 0
			}
			idle := s.bbr.idleProbe
			s.bbr.mode = s.bbr.priorMode
			if s.bbr.fullBWReached && s.bbr.mode == bbrStartup {
				s.bbrEnterProbeBW(now, false)
			}
			if s.bbr.mode == bbrProbeBW {
				s.bbr.cycleAt = now
			}
			if idle && s.bbr.mode == bbrProbeBW {
				// Resume through the drain phase:
				// the retained estimate describes
				// the path before the gap, and one
				// round paced below it lets fresh
				// samples replace it before a
				// probe-up round spends it.
				s.bbr.cycleIdx = 1
				s.bbr.cycleSeeded = true
			}
			s.bbr.idleProbe = false
			s.bbr.highRTTSince = time.Time{}
		}
		return
	}
	// Sustained queue: RTT standing far above the
	// baseline for a full baseline round while pacing
	// at or above the estimate means a queue the
	// estimate is feeding, from cross traffic or a
	// shrunken path the collapse test has not yet
	// caught. Step into the drain phase once so the
	// queue sheds instead of standing at the pacing
	// rate.
	if s.bbr.mode == bbrProbeBW && s.minRTT > 0 &&
		sample > 2*s.minRTT {
		if s.bbr.highRTTSince.IsZero() {
			s.bbr.highRTTSince = now
		} else if now.Sub(s.bbr.highRTTSince) >= s.minRTT &&
			bbrProbeBWGains[s.bbr.cycleIdx%len(bbrProbeBWGains)] >= 1 {
			s.bbr.cycleIdx = 1
			s.bbr.cycleAt = now
		}
		// A lengthened route stands at high RTT with
		// inflight near the old BDP: no queue stands,
		// the window sized for the old path is what
		// clocks delivery. Waiting out the baseline
		// filter expiry holds utilization at the old
		// window over the new RTT for the whole
		// window, so re-measure early once the high
		// RTT has sustained past a second. A standing
		// queue (inflight well above the BDP) takes
		// the drain and collapse paths instead.
		need := 4 * s.minRTT
		if need < time.Second {
			need = time.Second
		}
		if !s.bbr.highRTTSince.IsZero() &&
			now.Sub(s.bbr.highRTTSince) >= need &&
			s.bbr.bw > 0 && s.bbrBDP() > 0 &&
			float64(s.inflight) <=
				2.2*wireToPayload(s.bbrBDP()) &&
			(s.bbr.lastEarlyProbeAt.IsZero() ||
				now.Sub(s.bbr.lastEarlyProbeAt) >
					bbrMinRTTWindow) {
			s.bbr.highRTTSince = time.Time{}
			s.bbr.lastEarlyProbeAt = now
			s.bbrEnterProbeRTT(now, false)
			return
		}
	} else if s.minRTT <= 0 || sample <= s.minRTT+s.minRTT/2 {
		s.bbr.highRTTSince = time.Time{}
	}
	if nv := ccMinRTTUpdate(s.minRTT, sample, now.Sub(s.minRTTAt)); nv != s.minRTT {
		rising := nv > s.minRTT && s.minRTT > 0
		if rising && s.inflight > ccMinInflight {
			// A baseline rising on a sample taken
			// with a flight standing in queue
			// re-bases the filter on that queue.
			// Only a drained sample may raise it
			// outside PROBE_RTT; expiry and the
			// probe settle a lengthened path.
			return
		}
		s.minRTT = nv
		s.bbr.minRTTConfirms = 0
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
	var earliestPkt, latestPkt *udpPkt
	for _, pkt := range ackedPkts {
		if !pkt.bbrFirstSent.IsZero() {
			if earliestPkt == nil ||
				pkt.bbrFirstSent.Before(earliestPkt.bbrFirstSent) {
				earliestPkt = pkt
			}
			if latestPkt == nil ||
				pkt.bbrFirstSent.After(latestPkt.bbrFirstSent) {
				latestPkt = pkt
			}
		}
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
	// Cap-limited delivery measures the advertised
	// receive window, not the path, exactly as
	// app-limited delivery measures demand: the window
	// stood far below the congestion window at send
	// with demand backlogged behind it. Both are
	// limited for filter, round, and aggregation
	// purposes; a capped sample entering the filter
	// holds the estimate at the cap rate after the
	// window opens, and expiring rounds on it drops a
	// proven estimate to the cap.
	capLimited := len(ackedPkts) > 0
	for _, pkt := range ackedPkts {
		if !pkt.bbrCapLimited {
			capLimited = false
			break
		}
	}
	// Window-limited delivery: RTT far above the
	// baseline and the sample at the bound the
	// standing window over the actual RTT imposes.
	// A lengthened route clocks delivery at exactly
	// that bound with no queue standing; the sample
	// measures the window sized for the old path,
	// and entering it in the filter spirals the
	// window down to the floor over the new RTT. A
	// collapsed bottleneck delivers well below the
	// window bound, because the queue, not the
	// window, clocks the ACKs.
	ackedPayload := 0
	for _, pkt := range ackedPkts {
		ackedPayload += len(pkt.data)
	}
	if sample > 0 && b.bw > 0 && sample < b.bw/2 &&
		s.minRTT > 0 &&
		b.lastRTTSample > 2*s.minRTT &&
		s.inflight+ackedPayload > 0 {
		bound := float64(s.inflight+ackedPayload) *
			udpMaxDatagram / udpDataMax /
			b.lastRTTSample.Seconds()
		if sample >= 0.95*bound {
			capLimited = true
		}
	}
	limited := appLimited || capLimited
	bwBefore := b.bw
	// Bound the sample by the batch span: the earliest
	// packet in the batch carries an older snapshot,
	// so its interval spans the whole batch, and a
	// jitter-compressed ACK burst that inflates the
	// latest packet's sample is bounded by the
	// batch-span sample. The send span bounds it from
	// the other side: delivery over the batch cannot
	// exceed the rate the batch was sent at, plus one
	// packet interval.
	if sample > 0 && earliestPkt != nil &&
		!earliestPkt.bbrDeliveredAt.IsZero() {
		if iv := now.Sub(earliestPkt.bbrDeliveredAt); iv > 0 {
			if delta := b.delivered -
				earliestPkt.bbrDelivered; delta > 0 {
				if v := float64(delta) / iv.Seconds(); v < sample {
					sample = v
				}
			}
		}
	}
	if sample > 0 && earliestPkt != nil && latestPkt != nil &&
		latestPkt.bbrFirstSent.After(earliestPkt.bbrFirstSent) &&
		ackedWire > 0 {
		span := latestPkt.bbrFirstSent.Sub(earliestPkt.bbrFirstSent)
		pkts := ackedWire / bbrMSS
		if pkts > 1 {
			span += span / time.Duration(pkts-1)
		}
		if v := float64(ackedWire) / span.Seconds(); v < sample {
			sample = v
		}
	}
	// Bound the sample by the current round's average
	// delivery rate: ACK compression inside a round
	// cannot create delivered bytes, so a batch sample
	// far above the round average is timing, not
	// capacity. The allowance covers a probe phase
	// whose delivery is still ramping inside the round.
	if sample > 0 && !limited && !b.roundAt.IsZero() &&
		now.After(b.roundAt) {
		elapsed := now.Sub(b.roundAt)
		if s.minRTT <= 0 || elapsed >= s.minRTT/4 {
			if delta := b.delivered - b.roundDelivered; delta > 0 {
				avg := float64(delta) / elapsed.Seconds()
				if capRate := avg * 1.1; sample > capRate {
					sample = capRate
				}
			}
		}
	}
	// ACK aggregation allowance: delivery above what the
	// estimate predicts for the ACK spacing is aggregation
	// surplus. The EWMA tracks it, bounded by half the
	// BDP so jittered ACK return cannot add a whole
	// extra BDP of standing queue on top of the cwnd
	// gain, and it decays when ACKs clock at or below
	// the estimate. The spacing counted is capped at
	// the baseline round: a longer gap is idle or loss
	// recovery, not aggregation.
	if b.bw > 0 && !b.lastAckAt.IsZero() && !limited {
		dt := now.Sub(b.lastAckAt)
		if s.minRTT > 0 && dt > s.minRTT {
			dt = s.minRTT
		}
		surplus := float64(ackedWire) - b.bw*dt.Seconds()
		bound := s.bbrBDP() / 2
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
	// Bottleneck collapse: delivery far below the
	// estimate with RTT far above the propagation
	// baseline means the path shrank under a standing
	// queue. The ten-round max filter would otherwise
	// hold the old rate for ten queue-inflated rounds,
	// pacing into the queue the whole time. Expire the
	// filter so the estimate follows measured delivery;
	// ordinary jitter and cross traffic do not combine
	// a fourfold rate drop with a doubled RTT.
	// The test runs only where pacing is at or above
	// the estimate: in DRAIN, the PROBE_BW down phase,
	// and PROBE_RTT a low delivery rate is the sender's
	// own doing. Two consecutive qualifying batches are
	// required, so one jittered batch cannot discard
	// the estimate; no batch-size gate stands in front
	// of it, because aggregated ACKs every one or two
	// datagrams never carry a minimum window and a
	// gate on batch size disables the detector exactly
	// under real ACK clocking.
	pacingLimited := probeSample || b.mode == bbrDrain ||
		(b.mode == bbrProbeBW &&
			bbrProbeBWGains[b.cycleIdx%len(bbrProbeBWGains)] < 1)
	rttHigh := s.minRTT > 0 &&
		(s.srtt > 2*s.minRTT ||
			b.lastRTTSample > 2*s.minRTT)
	// Standing-queue evidence: inflight well above
	// the estimated BDP. A route that lengthened
	// shows the same high RTT and low delivery with
	// inflight near the old BDP, because the window
	// sized for the old path clocks delivery at
	// window over the new RTT; expiring the estimate
	// there spirals the window down instead of
	// re-baselining the delay.
	queueStanding := s.bbrBDP() > 0 &&
		float64(s.inflight+ackedPayload) >=
			1.5*wireToPayload(s.bbrBDP())
	if sample > 0 && !limited && !pacingLimited &&
		b.bw > 0 && sample < b.bw/4 && rttHigh &&
		queueStanding {
		b.collapseCount++
		if b.collapseCount >= 2 {
			b.collapseCount = 0
			b.bwFilter = [bbrBWFilterRounds]float64{}
			b.roundMax = 0
			b.bw = sample
		}
	} else if sample > 0 && !limited && !pacingLimited {
		// A pacing-limited batch neither proves nor
		// clears collapse: resetting the count there
		// lets a down phase interleaved with
		// qualifying batches postpone the detector
		// indefinitely.
		b.collapseCount = 0
	}
	if sample > 0 && capLimited && !probeSample && b.bw <= 0 {
		// A cap-limited sample before any estimate
		// exists still proves a lower bound on
		// capacity: delivery at that rate happened.
		// Seeding from it bounds pacing and the
		// inflight cap when the window opens instead
		// of leaving the window to grow with no
		// estimate to check it. It seeds only;
		// limited samples never update a standing
		// estimate.
		b.bw = sample
		b.bwFilter[b.round%bbrBWFilterRounds] = sample
		b.roundMax = sample
		s.estPeakAt = now
	}
	if sample > 0 && !limited &&
		!(pacingLimited && b.bw > 0 && sample <= b.bw &&
			s.minRTT > 0 && s.minRTT < 10*time.Millisecond) {
		s.lastSample = sample
		s.lastSampleAt = now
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
	if !limited {
		for _, pkt := range ackedPkts {
			if pkt.bbrDelivered >= b.nextRoundDelivered &&
				!pkt.bbrFirstSent.IsZero() {
				roundEnded = true
				break
			}
		}
	}
	roundRotated := false
	if roundEnded {
		b.nextRoundDelivered = b.delivered
		if b.roundMax > 0 {
			b.bwFilter[b.round%bbrBWFilterRounds] = b.roundMax
			b.bwFilterAt[b.round%bbrBWFilterRounds] = now
			// The next round's slot holds the sample
			// from ten rounds ago; clearing it as
			// the round turns keeps the filter to
			// the last ten rounds including the
			// one now starting, instead of eleven
			// with the current round's samples
			// raising the estimate beside a peak
			// that should already have expired.
			if s.minRTT >= 10*time.Millisecond ||
				now.Sub(b.bwFilterAt[(b.round+1)%bbrBWFilterRounds]) >=
					bbrFilterMinAge {
				b.bwFilter[(b.round+1)%bbrBWFilterRounds] = 0
			}
			b.round++
			b.roundMax = 0
			bw := 0.0
			for _, v := range b.bwFilter {
				if v > bw {
					bw = v
				}
			}
			b.bw = bw
			roundRotated = true
			b.roundDelivered = b.delivered
			b.roundAt = now
			s.bbrRoundEnd(now)
		}
	}
	if b.roundAt.IsZero() && !limited && sample > 0 {
		b.roundDelivered = b.delivered
		b.roundAt = now
	}
	// A gain phase whose round stalls behind a standing
	// queue or a capped ACK clock must not hold the
	// down phase for many baseline rounds: advance it
	// on time once two baseline rounds have passed in
	// the phase without a round ending.
	if b.mode == bbrProbeBW && !roundRotated && !limited &&
		s.minRTT > 0 && !b.cycleAt.IsZero() &&
		now.Sub(b.cycleAt) >= 2*s.minRTT {
		b.cycleIdx = (b.cycleIdx + 1) % len(bbrProbeBWGains)
		b.cycleAt = now
	}
	// Cap-episode tracking and STARTUP re-entry. A
	// sustained receive-window cap freezes or seeds the
	// estimate at the cap rate; when it opens, the
	// PROBE_BW cycle would take many rounds to probe
	// back to capacity, so a sustained episode ends in
	// STARTUP instead. Delivery well above the estimate
	// with an empty queue in PROBE_BW is the same
	// signature from a capacity increase. Both are
	// rate-limited so a stable path does not cycle
	// through STARTUP.
	enterStartup := func() {
		if !b.lastStartupAt.IsZero() &&
			now.Sub(b.lastStartupAt) < 5*time.Second {
			return
		}
		b.lastStartupAt = now
		b.mode = bbrStartup
		b.fullBW = b.bw
		b.fullBWCount = 0
		b.fullBWReached = false
	}
	if capLimited && ackedWire > 0 {
		if b.capLimitedSince.IsZero() {
			b.capLimitedSince = now
			b.capLimitedHighRTT = false
		}
		if rttHigh {
			b.capLimitedHighRTT = true
		}
	} else if !b.capLimitedSince.IsZero() && ackedWire > 0 &&
		!limited {
		sustained := now.Sub(b.capLimitedSince)
		need := time.Second
		if s.minRTT > 0 && 2*s.minRTT > need {
			need = 2 * s.minRTT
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
	if b.mode == bbrProbeBW && roundRotated && sample > 0 &&
		!limited && bwBefore > 0 && sample > bwBefore*1.15 &&
		s.minRTT > 0 && b.lastRTTSample > 0 &&
		b.lastRTTSample <= s.minRTT*5/4 {
		enterStartup()
	}
	// Standing queue: RTT far above the baseline for
	// consecutive rounds while delivery runs below the
	// estimate means the estimate stands above the
	// bottleneck share and pacing keeps the queue
	// full. Drain it and cap the filter at the
	// measured delivery instead of waiting out the max
	// filter. A lengthened route delivers at the
	// estimate and does not trigger this.
	if roundRotated && sample > 0 && !limited &&
		b.mode == bbrProbeBW && rttHigh && bwBefore > 0 &&
		sample < bwBefore*0.9 && queueStanding {
		b.highRTTRounds++
		if b.highRTTRounds >= 2 {
			b.highRTTRounds = 0
			capBw := sample * 1.1
			for i, v := range b.bwFilter {
				if v > capBw {
					b.bwFilter[i] = capBw
				}
			}
			if b.roundMax > capBw {
				b.roundMax = capBw
			}
			if capBw < b.bw {
				b.bw = capBw
			}
			b.mode = bbrDrain
		}
	} else if roundRotated {
		b.highRTTRounds = 0
	}
	// DRAIN exits once the queue STARTUP built has emptied to
	// the BDP; inflight is payload accounting, scaled to wire.
	if b.mode == bbrDrain {
		inflightWire := float64(s.inflight) * udpMaxDatagram / udpDataMax
		if inflightWire <= s.bbrBDP() {
			s.bbrEnterProbeBW(now, false)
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
		if limited && b.mode != bbrProbeRTT && s.cwnd > cwnd {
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
					s.bbrEnterProbeBW(now, false)
				}
			}
		}
	case bbrProbeBW:
		b.cycleIdx = (b.cycleIdx + 1) % len(bbrProbeBWGains)
		b.cycleAt = now
	}
}

// recvRateTau is the receive-rate integrator time
// constant. A burst of B bytes arriving at once raises
// the estimate by B/tau and no more, so a flight that
// lands together cannot read as a rate far above what
// any sustained delivery proved; silence decays the
// estimate on the same constant.
const recvRateTau = 500 * time.Millisecond

// noteRecvWire folds one accepted inbound datagram into the
// receive-rate estimate that floors the exempt refill, so an
// upload-only flow's ACK stream always clocks: the ACKs owed
// for received data must not wait on a download estimate that
// upload traffic never raises. The estimate is a leaky
// integrator: each datagram adds its wire length over
// the time constant, and the standing value decays
// toward zero over silence between datagrams, so the
// equilibrium under steady delivery is the delivery
// rate and a single burst is bounded by its size over
// the constant.
func (s *udpSession) noteRecvWire(n int, now time.Time) {
	if !s.recvLast.IsZero() && now.After(s.recvLast) {
		s.recvRate *= math.Exp(
			-now.Sub(s.recvLast).Seconds() /
				recvRateTau.Seconds())
	}
	s.recvLast = now
	s.recvRate += float64(n) / recvRateTau.Seconds()
	if ceiling := cfg.udpMbps * 1e6 / 8; ceiling > 0 &&
		s.recvRate > ceiling {
		s.recvRate = ceiling
	}
	if s.mux != nil {
		// Publish for grant sizing, with the time it
		// was proven: the inbound window a stream is
		// granted should follow the proven inbound
		// rate, decayed by its age, not the outbound
		// estimate or a stale inbound peak.
		s.mux.recvHint.Store(int64(s.recvRate))
		s.mux.recvHintAt.Store(now.UnixNano())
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
		rate *= math.Exp(-age / recvRateTau.Seconds())
	}
	return rate / (2 * udpDataMax) * 192 * 1.5
}
