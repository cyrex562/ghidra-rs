
i128 * __divti3(i128 *__return_storage_ptr__,i128 a)

{
  bool bVar1;
  undefined1 a_ [16];
  int iVar2;
  undefined1 b_ [16];
  uint uVar3;
  u128 *puVar4;
  i128 *in_a1;
  undefined8 in_stack_00000000;
  undefined8 uStackX_8;
  __u128 in_stack_00000018;
  uint in_stack_0000001c;
  
                    /* Unresolved local var: i128 an@[???]
                       Unresolved local var: i128 bn@[???]
                       Unresolved local var: i128 s@[???] */
  if (in_a1 == (i128 *)0x0) {
    in_a1 = __return_storage_ptr__;
  }
  bVar1 = (int)a._4_4_ < 0;
  iVar2 = (int)a;
  if (bVar1) {
    iVar2 = -(int)a - (uint)(in_a1 != (i128 *)0x0);
  }
  uVar3 = a._4_4_;
  if (bVar1) {
    uVar3 = -(a._4_4_ + ((int)a != 0) + (uint)((uint)-(int)a < (uint)(in_a1 != (i128 *)0x0)));
  }
  if (bVar1) {
    __return_storage_ptr__ = (i128 *)-(int)__return_storage_ptr__;
  }
  a_._4_4_ = uVar3;
  a_._0_4_ = iVar2;
  a_._8_8_ = in_stack_00000000;
  b_._8_4_ = SUB164((undefined1  [16])a >> 0x40,0);
  b_._0_8_ = uStackX_8;
  b_._12_4_ = SUB164((undefined1  [16])a >> 0x60,0);
  puVar4 = udivmod__func_180((u128 *)__return_storage_ptr__,(u128)a_,(u128)b_,in_stack_00000018);
  uVar3 = (int)(in_stack_0000001c ^ a._4_4_) >> 0x1f;
  return (i128 *)(((uint)puVar4 ^ uVar3) - uVar3);
}

