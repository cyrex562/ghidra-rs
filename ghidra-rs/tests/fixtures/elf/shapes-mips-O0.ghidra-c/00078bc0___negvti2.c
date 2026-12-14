
i128 * __negvti2(i128 *__return_storage_ptr__,i128 a)

{
  undefined1 a_ [16];
  undefined1 b_ [16];
  i128 *piVar1;
  i128 *in_a1;
  int iVar2;
  undefined4 unaff_retaddr;
  i128 *piStackY_40;
  undefined1 auStackY_3c [12];
  undefined4 uStack_10;
  
  uStack_10 = auStackY_3c + 0x34;
                    /* Unresolved local var: u128 N@[???]
                       Unresolved local var: i128 min@[???] */
  if ((__return_storage_ptr__ != (i128 *)0x0 || (int)a != 0) ||
      (in_a1 != (i128 *)0x0 || a._4_4_ != -0x80000000)) {
    return (i128 *)-(int)__return_storage_ptr__;
  }
  trap(0);
  if (__return_storage_ptr__ != (i128 *)0x0 || in_a1 != (i128 *)&DAT_80000000) {
    return (i128 *)-(int)__return_storage_ptr__;
  }
  trap(0);
  piVar1 = in_a1;
  if (in_a1 == (i128 *)0x0) {
    piVar1 = __return_storage_ptr__;
  }
  iVar2 = a._4_4_;
  if (a._4_4_ < 0) {
    iVar2 = -(a._4_4_ + (uint)((int)a != 0) + (uint)((uint)-(int)a < (uint)(piVar1 != (i128 *)0x0)))
    ;
  }
  if (-1 < iVar2) {
    if (a._4_4_ < 0) {
      __return_storage_ptr__ = (i128 *)-(int)__return_storage_ptr__;
    }
    return __return_storage_ptr__;
  }
  trap(0);
  piVar1 = in_a1;
  if ((int)in_a1 < 0) {
    piVar1 = (i128 *)-(int)((int)in_a1 + (uint)(__return_storage_ptr__ != (i128 *)0x0));
  }
  if ((int)piVar1 < 0) {
    trap(0);
    piVar1 = (i128 *)(((uint)__return_storage_ptr__ ^ (int)__return_storage_ptr__ >> 0x1f) -
                     ((int)__return_storage_ptr__ >> 0x1f));
    if ((int)piVar1 < 0) {
      trap(0);
      a_._12_4_ = unaff_retaddr;
      a_._8_4_ = auStackY_3c + 0x14;
      a_._4_4_ = iVar2;
      a_._0_4_ = (int)a;
      b_._4_4_ = unaff_retaddr;
      b_._0_4_ = auStackY_3c + 0x1c;
      b_._8_4_ = auStackY_3c + 0x24;
      b_._12_4_ = unaff_retaddr;
      udivmod__func_180((u128 *)__return_storage_ptr__,(u128)a_,(u128)b_,(__u128)&uStack_10);
      return piStackY_40;
    }
    return piVar1;
  }
  if ((int)in_a1 < 0) {
    __return_storage_ptr__ = (i128 *)-(int)__return_storage_ptr__;
  }
  return __return_storage_ptr__;
}

