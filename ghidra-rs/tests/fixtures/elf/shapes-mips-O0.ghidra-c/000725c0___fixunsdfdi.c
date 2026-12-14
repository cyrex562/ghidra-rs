
u64 __fixunsdfdi(f64 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  
  uVar6 = SUB84(a,0);
  uVar1 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u64 sig_mask@[???]
                       Unresolved local var: u64 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u64 significand@[???]
                       Unresolved local var: u64 result@[???] */
  uVar2 = 0;
  uVar3 = 0;
  if ((-1 < (longlong)a) && (uVar4 = (uVar1 & 0x7fffffff) >> 0x14, 0x3fe < uVar4)) {
    uVar2 = 0xffffffff;
    uVar3 = 0xffffffff;
    if (0xffffffbf < uVar4 - 0x43f) {
      uVar5 = uVar1 & 0xfffff | 0x100000;
      if (uVar4 < 0x433) {
        uVar1 = 0x33 - (uVar1 >> 0x14);
        uVar4 = uVar5 >> (uVar1 & 0x1f);
        uVar3 = uVar4;
        if ((uVar1 & 0x20) != 0) {
          uVar3 = 0;
        }
        uVar2 = (uVar5 << 1) << ((uVar1 & 0x3f ^ 0x1f) & 0x1f) | uVar6 >> (uVar1 & 0x1f);
        if ((uVar1 & 0x20) != 0) {
          uVar2 = uVar4;
        }
      }
      else {
        uVar1 = (uVar1 >> 0x14) + 0xd;
        uVar4 = uVar6 << (uVar1 & 0x1f);
        uVar2 = uVar4;
        uVar3 = uVar5 << (uVar1 & 0x1f) | (uVar6 >> 1) >> ((uVar1 & 0x3f ^ 0x1f) & 0x1f);
        if ((uVar1 & 0x20) != 0) {
          uVar2 = 0;
          uVar3 = uVar4;
        }
      }
    }
  }
  return CONCAT44(uVar3,uVar2);
}

