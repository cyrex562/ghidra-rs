
/* WARNING: Unknown calling convention */

u32 __fixunsdfsi(f64 a)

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
                       Unresolved local var: u32 result@[???] */
  uVar1 = 0;
  local_10 = (uint)((ulonglong)a >> 0x20);
  if (((-1 < (longlong)a) && (uVar2 = local_10 >> 0x14 & 0x7ff, 0x3fe < uVar2)) &&
     (uVar1 = 0xffffffff, 0xffffffdf < uVar2 - 0x41f)) {
    uStack_c = SUB84(a,0);
    uVar2 = local_10 & 0xfffff | 0x100000;
    uVar1 = 0x33 - (local_10 >> 0x14) & 0x3f;
    uVar1 = uStack_c >> uVar1 | uVar2 << (0x20 - uVar1 & 0x3f) | uVar2 >> (uVar1 - 0x20 & 0x3f);
  }
  return uVar1;
}

