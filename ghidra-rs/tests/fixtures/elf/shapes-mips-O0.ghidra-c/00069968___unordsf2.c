
/* WARNING: Unknown calling convention */

c_long __unordsf2(f32 a,f32 b)

{
                    /* Unresolved local var: u32 signBit@[???]
                       Unresolved local var: u32 absMask@[???]
                       Unresolved local var: u32 infRep@[???]
                       Unresolved local var: u32 bAbs@[???]
                       Unresolved local var: u32 aAbs@[???] */
  return (uint)(0x7f800000 < (uint)ABS((float)a) || 0x7f800000 < (uint)ABS((float)b));
}

