
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

i32 __aeabi_dcmpun(void)

{
  int in_r0;
  uint in_r1;
  int in_r2;
  uint in_r3;
  
                    /* Unresolved local var: u64 bAbs@[???]
                       Unresolved local var: u64 signBit@[???]
                       Unresolved local var: u64 absMask@[???]
                       Unresolved local var: u64 infRep@[???]
                       Unresolved local var: u64 aAbs@[???] */
  return (uint)(0x7fefffff < (in_r1 & 0x7fffffff) &&
                (uint)(in_r0 == 0) <= 0x7ff00000 - (in_r1 & 0x7fffffff) ||
               0x7fefffff < (in_r3 & 0x7fffffff) &&
               (uint)(in_r2 == 0) <= 0x7ff00000 - (in_r3 & 0x7fffffff));
}

