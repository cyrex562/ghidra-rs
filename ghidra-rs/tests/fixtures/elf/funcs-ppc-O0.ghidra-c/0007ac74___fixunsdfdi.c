
/* WARNING: Unknown calling convention */

u64 __fixunsdfdi(f64 a)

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
                       Unresolved local var: u64 result@[???] */
  uVar2 = 0;
  local_10 = (uint)((ulonglong)a >> 0x20);
  uVar1 = 0;
  if ((-1 < (longlong)a) && (uVar3 = local_10 >> 0x14 & 0x7ff, 0x3fe < uVar3)) {
    uVar1 = 0xffffffff;
    uVar2 = 0xffffffff;
    if (0xffffffbf < uVar3 - 0x43f) {
      uStack_c = SUB84(a,0);
      uVar1 = local_10 & 0xfffff | 0x100000;
      if (0x432 < uVar3) {
        uVar2 = (local_10 >> 0x14) + 0xd & 0x3f;
        return CONCAT44(uVar1 << uVar2 | uStack_c >> (0x20 - uVar2 & 0x3f) |
                        uStack_c << (uVar2 - 0x20 & 0x3f),uStack_c << uVar2);
      }
      uVar3 = 0x33 - (local_10 >> 0x14) & 0x3f;
      uVar2 = uStack_c >> uVar3 | uVar1 << (0x20 - uVar3 & 0x3f) | uVar1 >> (uVar3 - 0x20 & 0x3f);
      uVar1 = uVar1 >> uVar3;
    }
  }
  return CONCAT44(uVar1,uVar2);
}

