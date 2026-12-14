
i64 __fixdfdi(f64 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  
  uVar6 = SUB84(a,0);
  uVar4 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u64 sig_mask@[???]
                       Unresolved local var: u64 a_rep@[???]
                       Unresolved local var: u64 significand@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: i64 result@[???] */
  uVar2 = 0;
  uVar3 = (uVar4 & 0x7fffffff) >> 0x14;
  uVar1 = 0;
  if (0x3fe < uVar3) {
    if (uVar3 - 0x43e < 0xffffffc1) {
      uVar2 = ~((int)uVar4 >> 0x1f);
      uVar1 = (int)uVar4 >> 0x1f ^ 0x7fffffff;
    }
    else {
      uVar2 = uVar4 & 0xfffff | 0x100000;
      if (uVar3 < 0x433) {
        uVar1 = 0x33 - (uVar4 >> 0x14);
        uVar5 = uVar2 >> (uVar1 & 0x1f);
        uVar4 = uVar5;
        if ((uVar1 & 0x20) != 0) {
          uVar4 = 0;
        }
        uVar3 = (uVar2 << 1) << ((uVar1 & 0x3f ^ 0x1f) & 0x1f) | uVar6 >> (uVar1 & 0x1f);
        if ((uVar1 & 0x20) != 0) {
          uVar3 = uVar5;
        }
      }
      else {
        uVar1 = (uVar4 >> 0x14) + 0xd;
        uVar5 = uVar6 << (uVar1 & 0x1f);
        uVar3 = uVar5;
        uVar4 = uVar2 << (uVar1 & 0x1f) | (uVar6 >> 1) >> ((uVar1 & 0x3f ^ 0x1f) & 0x1f);
        if ((uVar1 & 0x20) != 0) {
          uVar3 = 0;
          uVar4 = uVar5;
        }
      }
      uVar2 = -uVar3;
      if (-1 < (longlong)a) {
        uVar2 = uVar3;
      }
      uVar1 = -(uVar4 + (uVar3 != 0));
      if (-1 < (longlong)a) {
        uVar1 = uVar4;
      }
    }
  }
  return CONCAT44(uVar1,uVar2);
}

