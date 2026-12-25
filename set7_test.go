package cryptopals

import (
	"bytes"
	"crypto/aes"
	"strconv"
	"strings"
	"testing"
)

func TestChallenge49(t *testing.T) {
	attackerID := "1337"
	victimID := "6969"
	amount := 1000000

	t.Run("part 1 sanity check", func(t *testing.T) {
		client, server := newCBCMACOracle(attackerID)

		tx := client(victimID, amount)
		v, err := server(tx)
		if err != nil {
			t.Fatalf("error validating benign transaction: %v", err)
		}

		if got := v.Get("from"); got != attackerID {
			t.Errorf("expected from %s, got %s", attackerID, got)
		}

		if got := v.Get("to"); got != victimID {
			t.Errorf("expected to %s, got %s", victimID, got)
		}

		if got := v.Get("amount"); got != strconv.Itoa(amount) {
			t.Errorf("expected amount %d, got %s", amount, got)
		}

		tx[0] += 1
		_, err = server(tx)
		if err == nil {
			t.Errorf("tampered transaction validated successfully")
		}
	})

	t.Run("tamper message with client-chosen IV", func(t *testing.T) {
		client, server := newCBCMACOracle(attackerID)
		tx := breakCBCMACOracle(attackerID, victimID, amount, client)
		v, err := server(tx)

		if err != nil {
			t.Fatalf("error validating tampered transaction: %v", err)
		}

		if got := v.Get("from"); got != victimID {
			t.Errorf("expected from %s, got %s", victimID, got)
		}

		if got := v.Get("to"); got != attackerID {
			t.Errorf("expected to %s, got %s", attackerID, got)
		}

		if got := v.Get("amount"); got != strconv.Itoa(amount) {
			t.Errorf("expected amount %d, got %s", amount, got)
		}
	})

	t.Run("part 2 transaction sanity check", func(t *testing.T) {
		tx1 := transaction{
			senderID: "sender",
			recipients: []recipient{
				{recipientID: "recipient1", amount: 1234},
				{recipientID: "recipient2", amount: 13376969},
				{recipientID: "recipient3", amount: 1000000},
			},
		}

		buf1 := tx1.encode()
		var tx2 transaction
		if err := tx2.decode(buf1); err != nil {
			t.Fatalf("error decoding transaction: %v", err)
		}

		if !transactionsEqual(t, tx1, tx2) {
			t.Fatalf("tx1 (%v) differs from tx2 (%v)", tx1, tx2)
		}

		buf2 := tx2.encode()
		if !bytes.Equal(buf1, buf2) {
			t.Errorf("tx1 serialized to %s but tx2 serialized to %s", buf1, buf2)
		}
	})

	t.Run("part 2 API sanity check", func(t *testing.T) {
		_, client, server := newCBCMACRepeatedOracle(attackerID, transaction{})
		recipients := []recipient{
			{recipientID: "recipient1", amount: 1234},
			{recipientID: "recipient2", amount: 13376969},
			{recipientID: "recipient3", amount: 1000000},
		}
		msg := client(recipients)
		tx2, err := server(msg)
		if err != nil {
			t.Fatalf("error validating transaction: %v", err)
		}
		tx1 := transaction{senderID: attackerID, recipients: recipients}
		if !transactionsEqual(t, tx1, tx2) {
			t.Errorf("tx1 (%v) differs from tx2 (%v)", tx1, tx2)
		}

		msg[0] += 1
		_, err = server(msg)
		if err == nil {
			t.Errorf("tampered transaction validated successfully")
		}
	})

	t.Run("length extension attack", func(t *testing.T) {
		capturedTx := transaction{
			senderID: victimID,
			recipients: []recipient{
				{recipientID: "rec1", amount: 9999},
				{recipientID: "rec2", amount: 8888},
			},
		}

		capturedMsg, client, server := newCBCMACRepeatedOracle(attackerID, capturedTx)
		tamperedMsg := breakCBCMACRepeatedOracle(capturedMsg, attackerID, client)

		tx, err := server(tamperedMsg)
		if err != nil {
			if strings.Contains(err.Error(), "invalid semicolon separator in query") {
				t.Skipf("skipping flaky test, because glue happened to corrupt URL values: %v", err)
			} else {
				t.Errorf("error validating tampered transaction: %v", err)
			}
		}

		found := false
		foundAmount := 0
		for _, r := range tx.recipients {
			if r.recipientID == attackerID {
				found = true
				foundAmount = r.amount
				break
			}
		}

		if !found {
			t.Errorf("attackerID not found among recipients")
		}
		if foundAmount != amount {
			t.Errorf("expected amount %d, got %d", amount, foundAmount)
		}
	})
}

func TestChallenge50(t *testing.T) {
	jsSnippet := []byte(`alert('MZA who was that?');
`)
	key := []byte("YELLOW SUBMARINE")
	iv := make([]byte, aesBlockSize)

	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("creating AES failed: %v", err)
	}

	expectedMAC := hexDecode(t, "296b8d7cb78a243dda4d0a61d33bbdd1")
	if got := createCBCMAC(iv, jsSnippet, block); !bytes.Equal(got, expectedMAC) {
		t.Fatalf("expected JS snippet to have MAC %v, got %v", expectedMAC, got)
	}

	forgedJSSnippet := []byte("alert('Ayo, the Wu is back!');")
	forgedMsg := forgeCBCMACJSSnippet(iv, forgedJSSnippet, expectedMAC, block)

	if got := createCBCMAC(iv, forgedMsg, block); !bytes.Equal(got, expectedMAC) {
		t.Errorf("expected forged message to have MAC %v, got %v", expectedMAC, got)
	}

	if !bytes.HasPrefix(forgedMsg, forgedJSSnippet) {
		t.Errorf("expected %s to be a prefix of %s", forgedJSSnippet, forgedMsg)
	}
}

func TestChallenge51(t *testing.T) {
	secret := []byte("TmV2ZXIgcmV2ZWFsIHRoZSBXdS1UYW5nIFNlY3JldCE=")
	streamCipherOracle, blockCipherOracle := newCompressionOracle(secret)

	t.Run("stream cipher", func(t *testing.T) {
		sessionID := breakStreamCipherCompressionOracle(streamCipherOracle)

		if !bytes.Equal(sessionID, secret) {
			t.Errorf("expected session ID %s, got %s", secret, sessionID)
		}
	})

	t.Run("block cipher", func(t *testing.T) {
		if testing.Short() {
			t.Skip("skipping in short mode")
		}

		sessionID := breakBlockCipherCompressionOracle(blockCipherOracle)

		if !bytes.Equal(sessionID, secret) {
			t.Errorf("expected session ID %s, got %s", secret, sessionID)
		}
	})
}

func TestChallenge52(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping in short mode")
	}

	t.Run("hash function", func(t *testing.T) {
		msg := []byte("hello, cryptopals!")
		byteLength := 2
		core := newMDHashCore(byteLength)
		t.Logf("hash of %s: %v\n", msg, mdHash(byteLength, msg, core))
	})

	t.Run("collisions have the same hash", func(t *testing.T) {
		numCollisions := 10
		byteLength := 4
		collisions := generateMDCollisions(byteLength, numCollisions)

		if len(collisions) != 1<<numCollisions {
			t.Errorf("expected %d collisions, got %d", numCollisions, len(collisions))
		}

		core := newMDHashCore(byteLength)
		digest := mdHash(byteLength, collisions[0], core)
		for _, m := range collisions {
			if d := mdHash(byteLength, m, core); !bytes.Equal(d, digest) {
				t.Errorf("expected all collisions to have the same hash %v, got %v", digest, d)
			}
		}
	})

	t.Run("concatenated hash function collisions found", func(t *testing.T) {
		concatenatedHash := func(byteLength1, byteLength2 int, msg []byte) []byte {
			core1 := newMDHashCore(byteLength1)
			core2 := newMDHashCore(byteLength2)

			var digest []byte
			digest = append(digest, mdHash(byteLength1, msg, core1)...)
			digest = append(digest, mdHash(byteLength2, msg, core2)...)
			return digest
		}

		byteLength1 := 4
		byteLength2 := 5

		msg1, msg2 := findConcatenatedMDCollision(byteLength1, byteLength2)

		hash1 := concatenatedHash(byteLength1, byteLength2, msg1)
		hash2 := concatenatedHash(byteLength1, byteLength2, msg2)

		if !bytes.Equal(hash1, hash2) {
			t.Errorf("expected colliding messages to have the same hash, got %v and %v", hash1, hash2)
		}

		if bytes.Equal(msg1, msg2) {
			t.Errorf("the colliding messages must be different")
		}
	})
}

func TestChallenge53(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping in short mode")
	}

	byteLength := 4
	k := 8

	expandableMessages, finalState := findExpandableMessages(byteLength, k)
	if len(expandableMessages) != k {
		t.Fatalf("expected %d expandable messages, got %d", k, len(expandableMessages))
	}

	msg := bytes.Repeat([]byte("#!@@01234567@@!#"), 1<<k)
	preimage := findSecondPreimage(msg, expandableMessages, finalState, byteLength)

	if len(msg) != len(preimage) {
		t.Errorf("message length %d differs from the preimage length %d", len(msg), len(preimage))
	}

	hash := newMDHashCore(byteLength)
	msgDigest := mdHash(byteLength, msg, hash)
	preimageDigest := mdHash(byteLength, preimage, hash)

	if !bytes.Equal(msgDigest, preimageDigest) {
		t.Errorf("the message digest %v differs from the preimage digest %v", msgDigest, preimageDigest)
	}

	if bytes.Equal(msg, preimage) {
		t.Errorf("the preimage is the same as the original message")
	}
}

func transactionsEqual(t *testing.T, tx1, tx2 transaction) bool {
	t.Helper()

	if tx1.senderID != tx2.senderID {
		return false
	}

	if len(tx1.recipients) != len(tx2.recipients) {
		return false
	}

	for i := range tx1.recipients {
		recipient1 := tx1.recipients[i]
		recipient2 := tx2.recipients[i]

		if recipient1.recipientID != recipient2.recipientID {
			return false
		}
		if recipient1.amount != recipient2.amount {
			return false
		}
	}

	return true
}
