------------------------- MODULE QorvexSPQR -------------------------
EXTENDS Integers, FiniteSets

CONSTANTS MaxEpoch, MaxN, MaxSkip, Retention, MaxQueue, MaxId

ASSUME
  /\ MaxEpoch \in Nat
  /\ MaxN \in Nat \ {0}
  /\ MaxSkip \in Nat
  /\ Retention \in Nat \ {0}
  /\ MaxQueue \in Nat \ {0}
  /\ MaxId \in Nat \ {0}

Epochs == 0..MaxEpoch
PairSet == [epoch : Epochs, n : 1..MaxN]
Messages ==
  [id : 1..MaxId,
   epoch : Epochs,
   n : 1..MaxN,
   update : {TRUE, FALSE},
   auth : {TRUE, FALSE}]

Pair(e, n) == [epoch |-> e, n |-> n]
PairOf(m) == Pair(m.epoch, m.n)
PairsOf(S) == {PairOf(m) : m \in S}
ZeroCounts == [e \in Epochs |-> 0]

VARIABLES
  aEpoch, bEpoch,
  aSendN, bSendN,
  aRecvMax, bRecvMax,
  skippedA, skippedB,
  a2b, b2a,
  sentA, sentB,
  seenA, seenB,
  nextId

vars ==
  <<aEpoch, bEpoch, aSendN, bSendN, aRecvMax, bRecvMax,
    skippedA, skippedB, a2b, b2a, sentA, sentB, seenA, seenB, nextId>>

Init ==
  /\ aEpoch = 0
  /\ bEpoch = 0
  /\ aSendN = ZeroCounts
  /\ bSendN = ZeroCounts
  /\ aRecvMax = ZeroCounts
  /\ bRecvMax = ZeroCounts
  /\ skippedA = {}
  /\ skippedB = {}
  /\ a2b = {}
  /\ b2a = {}
  /\ sentA = {}
  /\ sentB = {}
  /\ seenA = {}
  /\ seenB = {}
  /\ nextId = 1

RotateA ==
  /\ aEpoch = bEpoch
  /\ aEpoch < MaxEpoch
  /\ LET newEpoch == aEpoch + 1
     IN
       /\ aEpoch' = newEpoch
       /\ skippedA' =
            {p \in skippedA : p.epoch > newEpoch - Retention}
       /\ seenA' =
            {p \in seenA : p.epoch > newEpoch - Retention}
  /\ UNCHANGED
       <<bEpoch, aSendN, bSendN, aRecvMax, bRecvMax,
         skippedB, a2b, b2a, sentA, sentB, seenB, nextId>>

RotateB ==
  /\ bEpoch = aEpoch
  /\ bEpoch < MaxEpoch
  /\ LET newEpoch == bEpoch + 1
     IN
       /\ bEpoch' = newEpoch
       /\ skippedB' =
            {p \in skippedB : p.epoch > newEpoch - Retention}
       /\ seenB' =
            {p \in seenB : p.epoch > newEpoch - Retention}
  /\ UNCHANGED
       <<aEpoch, aSendN, bSendN, aRecvMax, bRecvMax,
         skippedA, a2b, b2a, sentA, sentB, seenA, nextId>>

SendA ==
  /\ aSendN[aEpoch] < MaxN
  /\ Cardinality(a2b) < MaxQueue
  /\ nextId <= MaxId
  /\ LET n == aSendN[aEpoch] + 1
         m == [id |-> nextId,
               epoch |-> aEpoch,
               n |-> n,
               update |-> (aEpoch > bEpoch),
               auth |-> TRUE]
     IN
       /\ a2b' = a2b \cup {m}
       /\ sentA' = sentA \cup {m}
       /\ aSendN' = [aSendN EXCEPT ![aEpoch] = n]
       /\ nextId' = nextId + 1
  /\ UNCHANGED
       <<aEpoch, bEpoch, bSendN, aRecvMax, bRecvMax,
         skippedA, skippedB, b2a, sentB, seenA, seenB>>

SendB ==
  /\ bSendN[bEpoch] < MaxN
  /\ Cardinality(b2a) < MaxQueue
  /\ nextId <= MaxId
  /\ LET n == bSendN[bEpoch] + 1
         m == [id |-> nextId,
               epoch |-> bEpoch,
               n |-> n,
               update |-> (bEpoch > aEpoch),
               auth |-> TRUE]
     IN
       /\ b2a' = b2a \cup {m}
       /\ sentB' = sentB \cup {m}
       /\ bSendN' = [bSendN EXCEPT ![bEpoch] = n]
       /\ nextId' = nextId + 1
  /\ UNCHANGED
       <<aEpoch, bEpoch, aSendN, aRecvMax, bRecvMax,
         skippedA, skippedB, a2b, sentA, seenA, seenB>>

CanReceiveAtoB(m) ==
  /\ m \in a2b
  /\ m.auth = TRUE
  /\ ((m.epoch = bEpoch + 1 /\ m.update)
      \/ (m.epoch <= bEpoch /\ m.epoch > bEpoch - Retention))
  /\ PairOf(m) \notin seenB
  /\ LET newEpoch == IF m.epoch > bEpoch THEN m.epoch ELSE bEpoch
         retainedSkipped ==
           {p \in skippedB : p.epoch > newEpoch - Retention}
     IN
       IF m.n > bRecvMax[m.epoch]
       THEN m.n - bRecvMax[m.epoch] - 1
              + Cardinality(retainedSkipped) <= MaxSkip
       ELSE PairOf(m) \in retainedSkipped

ReceiveAtoB(m) ==
  /\ CanReceiveAtoB(m)
  /\ LET oldMax == bRecvMax[m.epoch]
         newEpoch == IF m.epoch > bEpoch THEN m.epoch ELSE bEpoch
         pair == PairOf(m)
         retainedSkipped ==
           {p \in skippedB : p.epoch > newEpoch - Retention}
         newSkipped ==
           IF m.n > oldMax
           THEN retainedSkipped
                \cup {Pair(m.epoch, k) : k \in (oldMax + 1)..(m.n - 1)}
           ELSE retainedSkipped \ {pair}
         newSeen ==
           {p \in seenB : p.epoch > newEpoch - Retention} \cup {pair}
     IN
       /\ bEpoch' = newEpoch
       /\ bRecvMax' =
            IF m.n > oldMax
            THEN [bRecvMax EXCEPT ![m.epoch] = m.n]
            ELSE bRecvMax
       /\ skippedB' = newSkipped
       /\ seenB' = newSeen
       /\ a2b' = a2b \ {m}
  /\ UNCHANGED
       <<aEpoch, aSendN, bSendN, aRecvMax, skippedA,
         b2a, sentA, sentB, seenA, nextId>>

CanReceiveBtoA(m) ==
  /\ m \in b2a
  /\ m.auth = TRUE
  /\ ((m.epoch = aEpoch + 1 /\ m.update)
      \/ (m.epoch <= aEpoch /\ m.epoch > aEpoch - Retention))
  /\ PairOf(m) \notin seenA
  /\ LET newEpoch == IF m.epoch > aEpoch THEN m.epoch ELSE aEpoch
         retainedSkipped ==
           {p \in skippedA : p.epoch > newEpoch - Retention}
     IN
       IF m.n > aRecvMax[m.epoch]
       THEN m.n - aRecvMax[m.epoch] - 1
              + Cardinality(retainedSkipped) <= MaxSkip
       ELSE PairOf(m) \in retainedSkipped

ReceiveBtoA(m) ==
  /\ CanReceiveBtoA(m)
  /\ LET oldMax == aRecvMax[m.epoch]
         newEpoch == IF m.epoch > aEpoch THEN m.epoch ELSE aEpoch
         pair == PairOf(m)
         retainedSkipped ==
           {p \in skippedA : p.epoch > newEpoch - Retention}
         newSkipped ==
           IF m.n > oldMax
           THEN retainedSkipped
                \cup {Pair(m.epoch, k) : k \in (oldMax + 1)..(m.n - 1)}
           ELSE retainedSkipped \ {pair}
         newSeen ==
           {p \in seenA : p.epoch > newEpoch - Retention} \cup {pair}
     IN
       /\ aEpoch' = newEpoch
       /\ aRecvMax' =
            IF m.n > oldMax
            THEN [aRecvMax EXCEPT ![m.epoch] = m.n]
            ELSE aRecvMax
       /\ skippedA' = newSkipped
       /\ seenA' = newSeen
       /\ b2a' = b2a \ {m}
  /\ UNCHANGED
       <<bEpoch, aSendN, bSendN, bRecvMax, skippedB,
         a2b, sentA, sentB, seenB, nextId>>

DeliverAtoB == \E m \in a2b : ReceiveAtoB(m)
DeliverBtoA == \E m \in b2a : ReceiveBtoA(m)

TamperAtoB ==
  \E m \in a2b :
    /\ m.auth = TRUE
    /\ [m EXCEPT !.auth = FALSE] \notin a2b
    /\ a2b' = (a2b \ {m}) \cup {[m EXCEPT !.auth = FALSE]}
    /\ UNCHANGED
         <<aEpoch, bEpoch, aSendN, bSendN, aRecvMax, bRecvMax,
           skippedA, skippedB, b2a, sentA, sentB, seenA, seenB, nextId>>

TamperBtoA ==
  \E m \in b2a :
    /\ m.auth = TRUE
    /\ [m EXCEPT !.auth = FALSE] \notin b2a
    /\ b2a' = (b2a \ {m}) \cup {[m EXCEPT !.auth = FALSE]}
    /\ UNCHANGED
         <<aEpoch, bEpoch, aSendN, bSendN, aRecvMax, bRecvMax,
           skippedA, skippedB, a2b, sentA, sentB, seenA, seenB, nextId>>

RejectTamperedAtoB ==
  \E m \in a2b :
    /\ m.auth = FALSE
    /\ a2b' = a2b \ {m}
    /\ UNCHANGED
         <<aEpoch, bEpoch, aSendN, bSendN, aRecvMax, bRecvMax,
           skippedA, skippedB, b2a, sentA, sentB, seenA, seenB, nextId>>

RejectTamperedBtoA ==
  \E m \in b2a :
    /\ m.auth = FALSE
    /\ b2a' = b2a \ {m}
    /\ UNCHANGED
         <<aEpoch, bEpoch, aSendN, bSendN, aRecvMax, bRecvMax,
           skippedA, skippedB, a2b, sentA, sentB, seenA, seenB, nextId>>

ReplayAtoB ==
  \E m \in sentA :
    /\ m \notin a2b
    /\ (PairOf(m) \in seenB \/ m.epoch <= bEpoch - Retention)
    /\ Cardinality(a2b) < MaxQueue
    /\ a2b' = a2b \cup {m}
    /\ UNCHANGED
         <<aEpoch, bEpoch, aSendN, bSendN, aRecvMax, bRecvMax,
           skippedA, skippedB, b2a, sentA, sentB, seenA, seenB, nextId>>

ReplayBtoA ==
  \E m \in sentB :
    /\ m \notin b2a
    /\ (PairOf(m) \in seenA \/ m.epoch <= aEpoch - Retention)
    /\ Cardinality(b2a) < MaxQueue
    /\ b2a' = b2a \cup {m}
    /\ UNCHANGED
         <<aEpoch, bEpoch, aSendN, bSendN, aRecvMax, bRecvMax,
           skippedA, skippedB, a2b, sentA, sentB, seenA, seenB, nextId>>

RejectReplayAtoB ==
  \E m \in a2b :
    /\ (PairOf(m) \in seenB \/ m.epoch <= bEpoch - Retention)
    /\ a2b' = a2b \ {m}
    /\ UNCHANGED
         <<aEpoch, bEpoch, aSendN, bSendN, aRecvMax, bRecvMax,
           skippedA, skippedB, b2a, sentA, sentB, seenA, seenB, nextId>>

RejectReplayBtoA ==
  \E m \in b2a :
    /\ (PairOf(m) \in seenA \/ m.epoch <= aEpoch - Retention)
    /\ b2a' = b2a \ {m}
    /\ UNCHANGED
         <<aEpoch, bEpoch, aSendN, bSendN, aRecvMax, bRecvMax,
           skippedA, skippedB, a2b, sentA, sentB, seenA, seenB, nextId>>

Next ==
  \/ RotateA
  \/ RotateB
  \/ SendA
  \/ SendB
  \/ DeliverAtoB
  \/ DeliverBtoA
  \/ TamperAtoB
  \/ TamperBtoA
  \/ RejectTamperedAtoB
  \/ RejectTamperedBtoA
  \/ ReplayAtoB
  \/ ReplayBtoA
  \/ RejectReplayAtoB
  \/ RejectReplayBtoA

TypeOK ==
  /\ aEpoch \in Epochs
  /\ bEpoch \in Epochs
  /\ aSendN \in [Epochs -> 0..MaxN]
  /\ bSendN \in [Epochs -> 0..MaxN]
  /\ aRecvMax \in [Epochs -> 0..MaxN]
  /\ bRecvMax \in [Epochs -> 0..MaxN]
  /\ skippedA \subseteq PairSet
  /\ skippedB \subseteq PairSet
  /\ seenA \subseteq PairSet
  /\ seenB \subseteq PairSet
  /\ a2b \subseteq Messages
  /\ b2a \subseteq Messages
  /\ sentA \subseteq Messages
  /\ sentB \subseteq Messages
  /\ nextId \in 1..(MaxId + 1)

EpochsWithinOne ==
  /\ aEpoch <= bEpoch + 1
  /\ bEpoch <= aEpoch + 1

SkippedBounded ==
  /\ Cardinality(skippedA) <= MaxSkip
  /\ Cardinality(skippedB) <= MaxSkip

SkippedDisjointFromSeen ==
  /\ skippedA \cap seenA = {}
  /\ skippedB \cap seenB = {}

SkippedWithinRetention ==
  /\ \A p \in skippedA :
       p.epoch <= aEpoch /\ p.epoch > aEpoch - Retention
  /\ \A p \in skippedB :
       p.epoch <= bEpoch /\ p.epoch > bEpoch - Retention

SeenCountersNotAhead ==
  /\ \A p \in seenA : p.n <= aRecvMax[p.epoch]
  /\ \A p \in seenB : p.n <= bRecvMax[p.epoch]

AcceptedAuthenticMessages ==
  /\ seenA \subseteq PairsOf({m \in sentB : m.auth})
  /\ seenB \subseteq PairsOf({m \in sentA : m.auth})

UniqueSentCounters ==
  /\ Cardinality(PairsOf(sentA)) = Cardinality(sentA)
  /\ Cardinality(PairsOf(sentB)) = Cardinality(sentB)

QueueBounds ==
  /\ Cardinality(a2b) <= MaxQueue
  /\ Cardinality(b2a) <= MaxQueue

Spec == Init /\ [][Next]_vars

=============================================================================

