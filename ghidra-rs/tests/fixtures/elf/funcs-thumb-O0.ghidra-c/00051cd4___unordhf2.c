
c_long __unordhf2(f16 a,f16 b)

{
                    /* Unresolved local var: u16 bAbs@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: u16 infRep@[???] */
  return (uint)(0x7c00 < (ushort)ABS(a) || 0x7c00 < (ushort)ABS(b));
}

