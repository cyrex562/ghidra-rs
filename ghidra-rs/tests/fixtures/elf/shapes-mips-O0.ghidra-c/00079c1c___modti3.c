
/* WARNING: This function may have set the stack pointer */

i128 * __modti3(i128 *__return_storage_ptr__,i128 a)

{
  undefined1 a_ [16];
  int iVar1;
  i128 *in_a1;
  int iVar2;
  undefined4 unaff_s0;
  undefined4 unaff_s8;
  undefined4 unaff_retaddr;
  undefined8 uStackX_0;
  __u128 puStackX_8;
  uint local_20;
  undefined4 uStack_10;
  undefined4 uVar3;
  undefined4 uVar5;
  undefined8 uVar4;
  
  uVar5 = unaff_retaddr;
  uVar3 = unaff_s8;
  uVar4 = CONCAT44(uVar5,uVar3);
                    /* Unresolved local var: i128 an@[???]
                       Unresolved local var: i128 bn@[???]
                       Unresolved local var: u128 r@[???]
                       Unresolved local var: i128 s_a@[???] */
  if (in_a1 == (i128 *)0x0) {
    in_a1 = __return_storage_ptr__;
  }
  iVar1 = (int)a;
  if (a._4_4_ < 0) {
    iVar1 = -(int)a - (uint)(in_a1 != (i128 *)0x0);
  }
  iVar2 = a._4_4_;
  if (a._4_4_ < 0) {
    iVar2 = -(a._4_4_ + (uint)((int)a != 0) + (uint)((uint)-(int)a < (uint)(in_a1 != (i128 *)0x0)));
    __return_storage_ptr__ = (i128 *)-(int)__return_storage_ptr__;
  }
  a_._12_4_ = unaff_s0;
  a_._8_4_ = uStack_10;
  a_._4_4_ = iVar2;
  a_._0_4_ = iVar1;
  udivmod__func_180((u128 *)__return_storage_ptr__,(u128)a_,(u128)CONCAT88(uStackX_0,uVar4),
                    puStackX_8);
  return (i128 *)((local_20 ^ a._4_4_ >> 0x1f) - (a._4_4_ >> 0x1f));
}

