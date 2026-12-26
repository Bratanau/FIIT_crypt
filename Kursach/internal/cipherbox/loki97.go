package cipherbox

import "encoding/binary"

const loki97BlockSize = 16

type Loki97 struct {
	subkeys [48]uint64
}

func NewLoki97(key []byte) (*Loki97, error) {
	if len(key) != 16 && len(key) != 24 && len(key) != 32 {
		return nil, ErrInvalidKeySize
	}
	c := &Loki97{}
	c.makeKey(key)
	return c, nil
}

func (c *Loki97) BlockSize() int { return loki97BlockSize }

func (c *Loki97) EncryptBlock(dst, src []byte) error {
	if len(src) < 16 || len(dst) < 16 {
		return ErrInvalidBlock
	}
	L, R := binary.BigEndian.Uint64(src[:8]), binary.BigEndian.Uint64(src[8:])
	k := 0
	for range 16 {
		nR := R + c.subkeys[k]
		k++
		fOut := lokiF(nR, c.subkeys[k])
		k++
		nR += c.subkeys[k]
		k++
		R, L = L^fOut, nR
	}
	binary.BigEndian.PutUint64(dst[:8], R)
	binary.BigEndian.PutUint64(dst[8:], L)
	return nil
}

func (c *Loki97) DecryptBlock(dst, src []byte) error {
	if len(src) < 16 || len(dst) < 16 {
		return ErrInvalidBlock
	}
	L, R := binary.BigEndian.Uint64(src[:8]), binary.BigEndian.Uint64(src[8:])
	k := 47
	for range 16 {
		nR := R - c.subkeys[k]
		k--
		fOut := lokiF(nR, c.subkeys[k])
		k--
		nR -= c.subkeys[k]
		k--
		R, L = L^fOut, nR
	}
	binary.BigEndian.PutUint64(dst[:8], R)
	binary.BigEndian.PutUint64(dst[8:], L)
	return nil
}

func (c *Loki97) makeKey(key []byte) {
	k4 := binary.BigEndian.Uint64(key[:8])
	k3 := binary.BigEndian.Uint64(key[8:16])
	var k2, k1 uint64
	if len(key) == 16 {
		k2 = lokiF(k3, k4)
		k1 = lokiF(k4, k3)
	} else {
		k2 = binary.BigEndian.Uint64(key[16:24])
		if len(key) == 24 {
			k1 = lokiF(k4, k3)
		} else {
			k1 = binary.BigEndian.Uint64(key[24:32])
		}
	}
	delta := uint64(0x9e3779b97f4a7c15)
	deltaN := delta
	for i := range c.subkeys {
		t1 := k1 + k3
		t2 := t1 + deltaN
		fOut := lokiF(t2, k2)
		c.subkeys[i] = k4 ^ fOut
		k4, k3, k2, k1 = k3, k2, k1, c.subkeys[i]
		deltaN += delta
	}
}

func lokiGFMult(a, b, modulus, size int) int {
	p := 0
	for b != 0 {
		if b&1 != 0 {
			p ^= a
		}
		a <<= 1
		if a >= size {
			a ^= modulus
		}
		b >>= 1
	}
	return p
}

func lokiS1(x int) byte {
	x ^= 0x1fff
	y := lokiGFMult(x, x, 0x2911, 0x2000)
	return byte(lokiGFMult(x, y, 0x2911, 0x2000) & 0xff)
}

func lokiS2(x int) byte {
	x ^= 0x7ff
	y := lokiGFMult(x, x, 0xaa7, 0x800)
	return byte(lokiGFMult(x, y, 0xaa7, 0x800) & 0xff)
}

func lokiPByte(x byte) (uint32, uint32) {
	var high, low uint32
	for j := 0; j < 4; j++ {
		if x&(1<<j) != 0 {
			low |= 1 << uint(7+j*8)
		}
	}
	for j := 4; j < 8; j++ {
		if x&(1<<j) != 0 {
			high |= 1 << uint(7+(j-4)*8)
		}
	}
	return high, low
}

func lokiKP(A, B uint64) uint64 {
	Al, Ar, Br := uint32(A>>32), uint32(A), uint32(B)
	left := Al &^ Br
	left |= Ar & Br
	right := Ar &^ Br
	right |= Al & Br
	return uint64(left)<<32 | uint64(right)
}

func lokiF(A, B uint64) uint64 {
	d := lokiKP(A, B)
	dL, dR := uint32(d>>32), uint32(d)

	s := lokiS1(int((dL>>24 | dR<<8) & 0x1fff))
	eL, eR := lokiP(s, 7)
	s = lokiS2(int((dL >> 16) & 0x7ff))
	pL, pR := lokiP(s, 6)
	eL |= pL
	eR |= pR

	s = lokiS1(int((dL >> 8) & 0x1fff))
	pL, pR = lokiP(s, 5)
	eL |= pL
	eR |= pR
	s = lokiS2(int(dL & 0x7ff))
	pL, pR = lokiP(s, 4)
	eL |= pL
	eR |= pR

	s = lokiS2(int((dR>>24 | dL<<8) & 0x7ff))
	pL, pR = lokiP(s, 3)
	eL |= pL
	eR |= pR
	s = lokiS1(int((dR >> 16) & 0x1fff))
	pL, pR = lokiP(s, 2)
	eL |= pL
	eR |= pR

	s = lokiS2(int((dR >> 8) & 0x7ff))
	pL, pR = lokiP(s, 1)
	eL |= pL
	eR |= pR
	s = lokiS1(int(dR & 0x1fff))
	pL, pR = lokiP(s, 0)
	eL |= pL
	eR |= pR

	Bl := uint32(B >> 32)
	fL := uint32(lokiS2(int(((eL>>24)&0xff)|((Bl>>21)&0x700)))) << 24
	fL |= uint32(lokiS2(int(((eL>>16)&0xff)|((Bl>>18)&0x700)))) << 16
	fL |= uint32(lokiS1(int(((eL>>8)&0xff)|((Bl>>13)&0x1f00)))) << 8
	fL |= uint32(lokiS1(int((eL & 0xff) | ((Bl >> 8) & 0x1f00))))
	
	fR := uint32(lokiS2(int(((eR>>24)&0xff)|((Bl>>5)&0x700)))) << 24
	fR |= uint32(lokiS2(int(((eR>>16)&0xff)|((Bl>>2)&0x700)))) << 16
	fR |= uint32(lokiS1(int(((eR>>8)&0xff)|((Bl<<3)&0x1f00)))) << 8
	fR |= uint32(lokiS1(int((eR & 0xff) | ((Bl << 8) & 0x1f00))))
	return uint64(fL)<<32 | uint64(fR)
}

func lokiP(s byte, shift uint) (uint32, uint32) {
	high, low := lokiPByte(s)
	return high >> shift, low >> shift
}
