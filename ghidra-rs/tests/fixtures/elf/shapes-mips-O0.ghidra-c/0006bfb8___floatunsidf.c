
f64 __floatunsidf(u32 a)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  
                    /* Unresolved local var: f64 inf@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u64 result@[???]
                       Unresolved local var: u6 exp@[???] */
  if (a == 0) {
    uVar5 = 0;
    iVar2 = 0;
  }
  else {
                    /* Unresolved local var: u6 shift_amt@[???] */
    uVar3 = 0x34 - (LZCOUNT(a) ^ 0x1fU);
    uVar4 = a << (uVar3 & 0x1f);
    uVar5 = uVar4;
    uVar1 = (a >> 1) >> ((uVar3 & 0x3f ^ 0x1f) & 0x1f);
    if ((uVar3 & 0x20) != 0) {
      uVar5 = 0;
      uVar1 = uVar4;
    }
    iVar2 = (LZCOUNT(a) ^ 0x1fU) * 0x100000 + (uVar1 ^ 0x100000) + 0x3ff00000;
  }
  return (f64)CONCAT44(iVar2,uVar5);
}

