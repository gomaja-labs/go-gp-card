package scp03

import "github.com/gomaja-labs/go-uicc/apdu"

// BeginRMAC builds BEGIN R-MAC SESSION (Amendment D review v1.1.2.6 §7.1.3).
// Request RMAC or RMAC|REncryption. The optional challenge is included
// in the command MAC. Pass the command to the active session's Transmit
// or Wrap method. The increased protection applies to subsequent commands.
// The default omits Le (Amendment D review v1.1.2.6, table 7-8). For
// an upgrade from 13 to 33, callers may set Le to 256 to receive the
// existing R-MAC described in §7.1.3.6.
func BeginRMAC(level SecurityLevel, challenge []byte) (apdu.Command, error) {
	if level != RMAC && level != RMAC|REncryption {
		return apdu.Command{}, ErrConfig
	}
	// The shortest MAC is eight octets. A larger MAC or command
	// encryption may reduce this upper bound when wrapping the command.
	n := len(challenge)
	if n > 245 {
		return apdu.Command{}, apdu.ErrLength
	}
	var lv []byte
	if n >= 128 {
		lv = append(lv, 0x81)
	}
	lv = append(lv, byte(n))
	return apdu.Command{CLA: 0x80, INS: 0x7a, P1: byte(level), P2: 1, Data: append(lv, challenge...)}, nil
}

// EndRMAC builds END R-MAC SESSION (Amendment D review v1.1.2.6 §7.1.4).
// The response is still protected. Only a successful, authenticated
// response restores the level established by EXTERNAL AUTHENTICATE.
func EndRMAC() apdu.Command {
	return apdu.Command{CLA: 0x80, INS: 0x78, P2: 3, Le: 256}
}

// PrepareRMAC runs under the channel lock after local APDU checks.
// No counter or chaining value changes on rejection. A second BEGIN
// before END has unspecified behavior on a card, so reject it locally.
func (e *engine) PrepareRMAC(c apdu.Command) error {
	if c.CLA != 0x80 {
		return ErrConfig
	}
	switch c.INS {
	case 0x7a:
		extra := SecurityLevel(c.P1)
		validLe := c.Le == 0 || c.Le == 256 && e.level&RMAC != 0
		if c.P2 != 1 || !validLe || !validChallenge(c.Data) || e.extra != 0 || e.level&CMAC == 0 || len(e.rmac) == 0 {
			return ErrConfig
		}
		switch extra {
		case RMAC:
			if e.level&RMAC != 0 {
				return ErrConfig
			}
		case RMAC | REncryption:
			if !e.canEncryptResponse || e.level&CDecryption == 0 || e.level&REncryption != 0 {
				return ErrConfig
			}
		default:
			return ErrConfig
		}
		e.next = extra
	case 0x78:
		if c.P1 != 0 || c.P2 != 3 || c.Le != 256 || len(c.Data) != 0 || e.extra == 0 {
			return ErrConfig
		}
		e.next = 0
	default:
		return ErrConfig
	}
	return nil
}

// GPCS §11.1.5 and Amendment D review v1.1.2.6 §7.1.3.5. Even an empty LV has a length.
func validChallenge(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	if b[0] < 128 {
		return int(b[0]) == len(b)-1
	}
	return b[0] == 0x81 && len(b) >= 2 && b[1] >= 128 && int(b[1]) == len(b)-2
}

// Verify commits a response protection change only after verifying the
// reply using the previous level (Amendment D review v1.1.2.6 §§7.1.3.6, 7.1.4.6).
func (e *engine) Verify(r apdu.Response) (apdu.Response, error) {
	out, err := e.unwrap(r)
	if err != nil {
		return apdu.Response{}, err
	}
	if e.next != e.extra {
		switch {
		case out.SW == apdu.SWSuccess:
			if len(out.Data) != 0 {
				return apdu.Response{}, ErrResponse
			}
			e.extra = e.next
		case e.next != 0 && (out.SW.Success() || out.SW.SW1() == 0x62 || out.SW.SW1() == 0x63):
			// BEGIN may have activated response protection on the card.
			return apdu.Response{}, ErrResponse
		default:
			e.next = e.extra
		}
	}
	return out, nil
}
