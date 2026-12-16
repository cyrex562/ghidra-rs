
c_long __unordhf2(u16 a,u16 b)

{
                    /* Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: u16 infRep@[???]
                       Unresolved local var: u16 bAbs@[???] */
  if ((b & 0x7fff) < 0x7c01) {
    return (uint)(0x7c00 < (a & 0x7fff));
  }
  return 1;
}

