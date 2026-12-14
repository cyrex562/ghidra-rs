
u32 __fixunsdfsi(f64 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
  uVar1 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u64 sig_mask@[???]
                       Unresolved local var: u64 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u64 significand@[???]
                       Unresolved local var: u32 result@[???] */
  uVar2 = 0;
  if (((-1 < (longlong)a) && (uVar3 = (uVar1 & 0x7fffffff) >> 0x14, 0x3fe < uVar3)) &&
     (uVar2 = 0xffffffff, 0xffffffdf < uVar3 - 0x41f)) {
    uVar3 = 0x33 - (uVar1 >> 0x14);
    uVar1 = uVar1 & 0xfffff | 0x100000;
    uVar2 = (uVar1 << 1) << ((uVar3 & 0x3f ^ 0x1f) & 0x1f) | SUB84(a,0) >> (uVar3 & 0x1f);
    if ((uVar3 & 0x20) != 0) {
      uVar2 = uVar1 >> (uVar3 & 0x1f);
    }
  }
  return uVar2;
}

