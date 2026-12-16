
/* WARNING: Unknown calling convention */

c_long __unordsf2(f32 a,f32 b)

{
  undefined4 in_f1;
  undefined4 in_f2;
  
                    /* Unresolved local var: u32 signBit@[???]
                       Unresolved local var: u32 absMask@[???]
                       Unresolved local var: u32 infRep@[???]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u32 bAbs@[???] */
  if ((uint)ABS((float)(double)CONCAT44(b,in_f2)) < 0x7f800001) {
    return (uint)(0x7f800000 < (uint)ABS((float)(double)CONCAT44(a,in_f1)));
  }
  return 1;
}

