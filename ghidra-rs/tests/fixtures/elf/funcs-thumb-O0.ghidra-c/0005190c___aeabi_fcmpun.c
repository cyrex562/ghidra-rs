
i32 __aeabi_fcmpun(f32 a,f32 b)

{
  uint in_r0;
  uint in_r1;
  
                    /* Unresolved local var: u32 signBit@[???]
                       Unresolved local var: u32 absMask@[???]
                       Unresolved local var: u32 infRep@[???]
                       Unresolved local var: u32 bAbs@[???]
                       Unresolved local var: u32 aAbs@[???] */
  return (uint)(0x7f800000 < (in_r0 & 0x7fffffff) || 0x7f800000 < (in_r1 & 0x7fffffff));
}

