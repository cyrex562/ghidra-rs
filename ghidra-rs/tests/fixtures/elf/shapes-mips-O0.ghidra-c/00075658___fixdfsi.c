
i32 __fixdfsi(f64 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
  uVar4 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u64 sig_mask@[???]
                       Unresolved local var: u64 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u64 significand@[???]
                       Unresolved local var: i32 result@[???] */
  uVar3 = (uVar4 & 0x7fffffff) >> 0x14;
  uVar1 = 0;
  if (0x3fe < uVar3) {
    if (uVar3 - 0x41e < 0xffffffe1) {
      uVar1 = (int)uVar4 >> 0x1f ^ 0x7fffffff;
    }
    else {
      uVar2 = 0x33 - (uVar4 >> 0x14);
      uVar1 = uVar4 & 0xfffff | 0x100000;
      uVar3 = (uVar1 << 1) << ((uVar2 & 0x3f ^ 0x1f) & 0x1f) | SUB84(a,0) >> (uVar2 & 0x1f);
      if ((uVar2 & 0x20) != 0) {
        uVar3 = uVar1 >> (uVar2 & 0x1f);
      }
      uVar1 = -uVar3;
      if (-1 < (longlong)a) {
        uVar1 = uVar3;
      }
    }
  }
  return uVar1;
}

