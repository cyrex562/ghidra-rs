
compiler_rt_f80__struct_2_Abi *
__powixf2(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,compiler_rt_f80__struct_2_Abi *a,
         i32 b)

{
  undefined1 *puVar1;
  ulonglong uVar2;
  undefined1 *puVar3;
  undefined1 *puVar4;
  undefined1 *puVar5;
  undefined1 *puVar6;
  undefined1 *puVar7;
  u16 *puVar8;
  uint uVar9;
  undefined1 unaff__r15;
  undefined1 unaff__r16;
  undefined1 unaff__r17;
  undefined1 unaff__r24;
  u16 uVar10;
  undefined1 unaff__r26;
  compiler_rt_f80__struct_2_Abi *b_00;
  uint in_stack_00000014;
  undefined1 uStack_9d;
  compiler_rt_f80__struct_2_Abi *local_9c;
  compiler_rt_f80__struct_2_Abi *local_98;
  compiler_rt_f80__struct_2_Abi *local_94;
  u16 local_90;
  undefined1 local_8e;
  undefined1 local_8d;
  undefined1 local_8c;
  undefined1 local_8b;
  undefined1 local_8a;
  undefined1 local_89;
  compiler_rt_f80__struct_2_Abi *local_88 [4];
  compiler_rt_f80__struct_2_Abi *local_78;
  compiler_rt_f80__struct_2_Abi *local_74;
  u16 local_70;
  undefined1 local_6e;
  undefined1 local_6d;
  undefined1 local_6c;
  undefined1 local_6b;
  undefined1 local_6a;
  undefined1 local_69;
  undefined1 uStack_67;
  undefined1 uStack_66;
  undefined1 uStack_65;
  undefined1 uStack_64;
  undefined1 uStack_63;
  undefined1 auStack_62 [2];
  u16 auStack_60 [4];
  undefined1 local_57;
  undefined1 local_56;
  undefined1 local_55;
  undefined1 local_54;
  undefined1 local_53;
  undefined1 local_52 [2];
  u16 local_50 [40];
  
  uVar2 = ZEXT48(a);
  uVar10 = 0x3fff;
  b_00 = (compiler_rt_f80__struct_2_Abi *)0x80000000;
  local_9c = (compiler_rt_f80__struct_2_Abi *)0x0;
  uVar9 = in_stack_00000014;
                    /* Unresolved local var: i32 x_b@[???]
                       Unresolved local var: f80 r@[???]
                       Unresolved local var: f80 x_a@[???] */
  while( true ) {
    if ((uVar9 & 1) != 0) {
      __mulxf3((compiler_rt_f80__struct_2_Abi *)&local_78,(compiler_rt_f80__struct_2_Abi *)uVar2,
               b_00);
      local_9c = local_74;
      b_00 = local_78;
      uVar10 = local_70;
      uStack_9d = local_6e;
      unaff__r17 = local_6d;
      unaff__r16 = local_6c;
      unaff__r15 = local_6b;
      unaff__r26 = local_6a;
      unaff__r24 = local_69;
    }
    if (uVar9 + 1 < 3) break;
    uVar9 = ((int)uVar9 >> 1) + (uint)((int)uVar9 < 0 && (uVar9 & 1) != 0);
    __mulxf3((compiler_rt_f80__struct_2_Abi *)local_88,(compiler_rt_f80__struct_2_Abi *)uVar2,
             (compiler_rt_f80__struct_2_Abi *)b);
    b = (i32)local_88[0];
  }
  if ((int)in_stack_00000014 < 0) {
    __divxf3((compiler_rt_f80__struct_2_Abi *)&local_98,local_9c,
             (compiler_rt_f80__struct_2_Abi *)0x80000000);
    puVar1 = &uStack_67;
    puVar3 = &uStack_66;
    puVar4 = &uStack_65;
    puVar5 = &uStack_64;
    puVar6 = &uStack_63;
    puVar7 = auStack_62;
    puVar8 = auStack_60;
    local_9c = local_94;
  }
  else {
    puVar1 = &local_57;
    puVar3 = &local_56;
    puVar4 = &local_55;
    puVar5 = &local_54;
    puVar6 = &local_53;
    puVar7 = local_52;
    puVar8 = local_50;
    local_98 = b_00;
    local_8e = uStack_9d;
    local_90 = uVar10;
    local_8d = unaff__r17;
    local_8c = unaff__r16;
    local_8b = unaff__r15;
    local_8a = unaff__r26;
    local_89 = unaff__r24;
  }
  *puVar1 = local_89;
  *puVar8 = local_90;
  *puVar7 = local_8e;
  *puVar6 = local_8d;
  *puVar5 = local_8c;
  *puVar4 = local_8b;
  *puVar3 = local_8a;
  *(compiler_rt_f80__struct_2_Abi **)((int)&__return_storage_ptr__->mantissa + 4) = local_9c;
  *(compiler_rt_f80__struct_2_Abi **)&__return_storage_ptr__->mantissa = local_98;
  __return_storage_ptr__->exponent = local_90;
  return __return_storage_ptr__;
}

