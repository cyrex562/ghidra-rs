
i128 * __ashrti3(i128 *__return_storage_ptr__,i128 *a,i32 b)

{
  uint in__r7;
  i128 *piVar1;
  
                    /* Unresolved local var: compiler_rt.HalveInt(i128,true) output@[???] */
  if ((int)in__r7 < 0x40) {
    if (in__r7 == 0) {
      return __return_storage_ptr__;
    }
    piVar1 = (i128 *)((int)__return_storage_ptr__ >> (in__r7 & 0x3f));
  }
  else {
    piVar1 = (i128 *)((int)__return_storage_ptr__ >> 0x1f);
  }
  return piVar1;
}

