
/* WARNING: Unknown calling convention */

i64 __fixdfdi(f64 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint local_10;
  uint uStack_c;
  
                    /* Unresolved local var: u64 a_rep@[???]
                       Unresolved local var: u64 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u64 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: i64 result@[???] */
  local_10 = (uint)((ulonglong)a >> 0x20);
  uVar3 = local_10 >> 0x14 & 0x7ff;
  uVar1 = 0;
  uStack_c = 0;
  if (0x3fe < uVar3) {
    if (uVar3 - 0x43e < 0xffffffc1) {
      uStack_c = 0xffffffff;
      uVar3 = 0;
      uVar1 = 0x7fffffff;
      uVar2 = 0x80000000;
    }
    else {
      uStack_c = SUB84(a,0);
      uVar1 = local_10 & 0xfffff | 0x100000;
      if (uVar3 < 0x433) {
        uVar3 = 0x33 - (local_10 >> 0x14) & 0x3f;
        uStack_c = uStack_c >> uVar3 | uVar1 << (0x20 - uVar3 & 0x3f) |
                   uVar1 >> (uVar3 - 0x20 & 0x3f);
        uVar1 = uVar1 >> uVar3;
        uVar3 = -uStack_c;
        uVar2 = -((uStack_c != 0) + uVar1);
      }
      else {
        uVar3 = (local_10 >> 0x14) + 0xd & 0x3f;
        uVar1 = uVar1 << uVar3 | uStack_c >> (0x20 - uVar3 & 0x3f) |
                uStack_c << (uVar3 - 0x20 & 0x3f);
        uStack_c = uStack_c << uVar3;
        uVar3 = -uStack_c;
        uVar2 = -((uStack_c != 0) + uVar1);
      }
    }
    if ((longlong)a < 0) {
      uVar1 = uVar2;
      uStack_c = uVar3;
    }
  }
  return CONCAT44(uVar1,uStack_c);
}

