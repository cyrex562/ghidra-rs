
f64 __aeabi_f2d(f32 a)

{
  uint in_r0;
  uint uVar1;
  undefined4 in_s1;
  
                    /* Unresolved local var: u32 a@[DW_OP_reg0(r0)]
                       Unresolved local var: u32 aRep@[DW_OP_reg0(r0)]
                       Unresolved local var: u64 dstMinNormal@[???]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u64 absResult@[???]
                       Unresolved local var: u64 result@[???] */
  uVar1 = in_r0 & 0x7fffffff;
  if ((uVar1 - 0x800000 >> 0x18 < 0x7f) || (0xfe < uVar1 >> 0x17)) {
    return (f64)CONCAT44(in_s1,a);
  }
  if (uVar1 == 0) {
    return (f64)CONCAT44(in_s1,a);
  }
                    /* Unresolved local var: u32 resultExponent@[???] */
  return (f64)CONCAT44(in_s1,a);
}

