
compiler_rt_f80__struct_2_Abi *
__truncx(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,compiler_rt_f80__struct_2_Abi *x)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr___00;
  ulonglong uVar8;
  compiler_rt_f128__struct_0_Abi__struct_1 *a;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r5;
  compiler_rt_f128__struct_0_Abi__struct_1 *b;
  ulonglong uVar9;
  ulonglong in_r6;
  ulonglong uVar10;
  ulonglong in_r7;
  uint uVar11;
  undefined1 local_a0 [8];
  u16 local_98;
  undefined4 local_90;
  undefined4 local_8c;
  undefined4 local_88;
  undefined4 local_84;
  uint local_80;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_7c;
  uint local_78;
  uint local_74;
  compiler_rt_f128__struct_0_Abi__struct_1 ***local_6c;
  undefined4 local_68;
  undefined4 local_64;
  undefined4 local_60;
  undefined4 local_5c;
  uint local_58 [4];
  compiler_rt_f128__struct_0_Abi__struct_1 *local_48;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_44;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_40;
  uint local_3c;
  compiler_rt_f128__struct_0_Abi__struct_1 **local_34 [13];
  
  uVar10 = in_r6;
  __return_storage_ptr___00 = __extendxftf2(in__r5,(compiler_rt_f80__struct_2_Abi *)in_r6);
  b = (compiler_rt_f128__struct_0_Abi__struct_1 *)in_r7;
  a = (compiler_rt_f128__struct_0_Abi__struct_1 *)in_r6;
                    /* Unresolved local var: i32 e@[???]
                       Unresolved local var: u128 m@[???] */
  uVar9 = (ulonglong)((uint)__return_storage_ptr___00 >> 0x10) & 0x7fff;
  if (uVar9 < 0x406f) {
    uVar8 = 1;
    if (0x3ffe < uVar9) {
      uVar8 = uVar9 - 0x3fef;
    }
    local_58[3] = 0xffffffff;
    iVar7 = -((uint)((uVar8 & 0xffffffff) >> 3) & 0xc);
    local_58[2] = 0xffffffff;
    uVar6 = (uint)uVar8 & 0x1f;
    local_58[1] = 0xffffffff;
    uVar11 = 0x20 - uVar6;
    local_58[0] = 0xffffffff;
    local_5c = 0;
    local_60 = 0;
    local_64 = 0;
    local_68 = 0;
    uVar1 = *(uint *)((int)local_58 + iVar7 + 8);
    uVar2 = *(uint *)((int)local_58 + iVar7 + 4);
    uVar3 = *(uint *)((int)local_58 + iVar7) >> uVar6;
    uVar4 = uVar1 << (uVar11 & 0x3f) | *(uint *)((int)local_58 + iVar7 + 0xc) >> uVar6;
    uVar5 = *(uint *)((int)local_58 + iVar7) << (uVar11 & 0x3f) | uVar2 >> uVar6;
    uVar1 = uVar2 << (uVar11 & 0x3f) | uVar1 >> uVar6;
    if (((uVar4 & uVar10) != 0 || (uVar5 & in_r6) != 0) ||
        ((uVar1 & in_r7) != 0 || (uVar3 & (uint)__return_storage_ptr___00) != 0)) {
      local_44 = a;
      local_3c = (uint)uVar10;
      local_40 = b;
      local_48 = __addtf3(__return_storage_ptr___00,a,b);
      local_34[0] = &local_48;
      local_6c = local_34;
      local_80 = (uint)__return_storage_ptr___00 & (uVar3 ^ 0xffffffff);
      local_7c = (compiler_rt_f128__struct_0_Abi__struct_1 *)((uint)a & (uVar5 ^ 0xffffffff));
      local_78 = (uint)b & (uVar1 ^ 0xffffffff);
      local_74 = (uint)uVar10 & (uVar4 ^ 0xffffffff);
      local_84 = 0;
      local_88 = 0;
      local_8c = 0;
      local_90 = 0;
      a = local_7c;
    }
  }
  __trunctfxf2((compiler_rt_f80__struct_2_Abi *)local_a0,a);
  __return_storage_ptr__->exponent = local_98;
  *(undefined4 *)&__return_storage_ptr__->mantissa = local_a0._0_4_;
  *(undefined4 *)((int)&__return_storage_ptr__->mantissa + 4) = local_a0._4_4_;
  return (compiler_rt_f80__struct_2_Abi *)local_a0._4_4_;
}

