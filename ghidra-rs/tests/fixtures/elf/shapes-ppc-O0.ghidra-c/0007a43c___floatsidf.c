
f64 __floatsidf(i32 a)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  undefined4 in__r4;
  
                    /* Unresolved local var: f64 inf@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u64 sign_bit@[???]
                       Unresolved local var: u64 result@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u6 exp@[???] */
  if (a == 0) {
    return (f64)CONCAT44(0x10000,in__r4);
  }
  uVar3 = (a ^ a >> 0x1f) - (a >> 0x1f);
                    /* Unresolved local var: u6 shift_amt@[???] */
  uVar1 = 0x34U - (int)(LZCOUNT(uVar3) ^ 0x1fU) & 0x3f;
  iVar2 = (int)((LZCOUNT(uVar3) ^ 0x1fU) << 0x14);
  return (f64)CONCAT44(iVar2 + ((uVar3 >> (0x20 - uVar1 & 0x3f) | uVar3 << (uVar1 - 0x20 & 0x3f)) ^
                               0x100000) + 0x3ff00000 | a & 0x80000000U,iVar2);
}

