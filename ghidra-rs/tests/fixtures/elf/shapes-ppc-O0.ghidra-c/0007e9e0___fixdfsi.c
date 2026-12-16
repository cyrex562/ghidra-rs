
/* WARNING: Unknown calling convention */

i32 __fixdfsi(f64 a)

{
  uint uVar1;
  uint uVar2;
  uint local_10;
  uint uStack_c;
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u64 sig_mask@[???]
                       Unresolved local var: u64 a_rep@[???]
                       Unresolved local var: u64 significand@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: i32 result@[???] */
  uVar1 = 0;
  local_10 = (uint)((ulonglong)a >> 0x20);
  uVar2 = local_10 >> 0x14 & 0x7ff;
  if (0x3fe < uVar2) {
    if (uVar2 - 0x41e < 0xffffffe1) {
      uVar1 = 0x7fffffff - ((int)local_10 >> 0x1f);
    }
    else {
      uStack_c = SUB84(a,0);
      uVar1 = 0x33 - (local_10 >> 0x14) & 0x3f;
      uVar2 = local_10 & 0xfffff | 0x100000;
      uVar1 = uStack_c >> uVar1 | uVar2 << (0x20 - uVar1 & 0x3f) | uVar2 >> (uVar1 - 0x20 & 0x3f);
      if ((longlong)a < 0) {
        return -uVar1;
      }
    }
  }
  return uVar1;
}

