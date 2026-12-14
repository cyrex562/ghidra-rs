
f64 __floatsidf(i32 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  
                    /* Unresolved local var: f64 inf@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u64 sign_bit@[???]
                       Unresolved local var: u64 result@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u6 exp@[???] */
  if (a == 0) {
    uVar5 = 0;
    uVar2 = 0;
  }
  else {
    uVar1 = (a ^ a >> 0x1f) - (a >> 0x1f);
                    /* Unresolved local var: u6 shift_amt@[???] */
    uVar3 = 0x34 - (LZCOUNT(uVar1) ^ 0x1fU);
    uVar4 = uVar1 << (uVar3 & 0x1f);
    uVar5 = uVar4;
    uVar2 = (uVar1 >> 1) >> ((uVar3 & 0x3f ^ 0x1f) & 0x1f);
    if ((uVar3 & 0x20) != 0) {
      uVar5 = 0;
      uVar2 = uVar4;
    }
    uVar2 = (LZCOUNT(uVar1) ^ 0x1fU) * 0x100000 + (uVar2 ^ 0x100000) + 0x3ff00000 | a & 0x80000000U;
  }
  return (f64)CONCAT44(uVar2,uVar5);
}

