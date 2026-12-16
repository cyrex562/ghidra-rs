
i128 * __ashlti3(i128 *__return_storage_ptr__,i128 *a,i32 b)

{
  uint uVar1;
  i128 *piVar2;
  uint in__r6;
  uint in__r7;
  
                    /* Unresolved local var: compiler_rt.HalveInt(i128,false) output@[???] */
  if ((int)in__r7 < 0x40) {
    if (in__r7 == 0) {
      return __return_storage_ptr__;
    }
    piVar2 = (i128 *)((uint)b >> (-in__r7 & 0x3f) |
                     (int)__return_storage_ptr__ << (in__r7 & 0x3f) |
                     (uint)a >> (0x20 - in__r7 & 0x3f) | (int)a << (in__r7 - 0x20 & 0x3f));
  }
  else {
    uVar1 = in__r7 & 0x3f;
    piVar2 = (i128 *)(b << uVar1 | in__r6 >> (0x20 - uVar1 & 0x3f) | in__r6 << (uVar1 - 0x20 & 0x3f)
                     );
  }
  return piVar2;
}

