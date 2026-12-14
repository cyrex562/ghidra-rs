
i128 * __ashlti3(i128 *__return_storage_ptr__,i128 a,i32 b)

{
  uint uVar1;
  
  uVar1 = SUB164((undefined1  [16])a >> 0x40,0);
                    /* Unresolved local var: compiler_rt.HalveInt(i128,false) output@[???]
                       Unresolved local var: compiler_rt.HalveInt(i128,false) input@[???] */
  if ((int)uVar1 < 0x40) {
    if ((uVar1 != 0) &&
       (__return_storage_ptr__ = (i128 *)((int)__return_storage_ptr__ << (uVar1 & 0x1f)),
       (uVar1 & 0x20) != 0)) {
      __return_storage_ptr__ = (i128 *)0x0;
    }
  }
  else {
    __return_storage_ptr__ = (i128 *)0x0;
  }
  return __return_storage_ptr__;
}

