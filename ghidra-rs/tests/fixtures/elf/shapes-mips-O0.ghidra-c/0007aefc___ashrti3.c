
i128 * __ashrti3(i128 *__return_storage_ptr__,i128 a,i32 b)

{
  uint uVar1;
  uint in_a1;
  uint uVar2;
  uint uVar3;
  
  uVar3 = SUB164((undefined1  [16])a >> 0x40,0);
                    /* Unresolved local var: compiler_rt.HalveInt(i128,true) output@[???]
                       Unresolved local var: compiler_rt.HalveInt(i128,true) input@[???] */
  if ((int)uVar3 < 0x40) {
    if (uVar3 != 0) {
      uVar2 = (uint)a << (-uVar3 & 0x1f);
      uVar1 = (in_a1 << 1) << ((uVar3 ^ 0x1f) & 0x1f) |
              (uint)__return_storage_ptr__ >> (uVar3 & 0x1f);
      if ((uVar3 & 0x20) != 0) {
        uVar1 = in_a1 >> (uVar3 & 0x1f);
      }
      if ((-uVar3 & 0x20) != 0) {
        uVar2 = 0;
      }
      __return_storage_ptr__ = (i128 *)(uVar2 | uVar1);
    }
  }
  else {
    __return_storage_ptr__ =
         (i128 *)((a._4_4_ << 1) << ((uVar3 & 0x3f ^ 0x1f) & 0x1f) | (uint)a >> (uVar3 & 0x1f));
    if ((uVar3 & 0x20) != 0) {
      __return_storage_ptr__ = (i128 *)(a._4_4_ >> (uVar3 & 0x1f));
    }
  }
  return __return_storage_ptr__;
}

