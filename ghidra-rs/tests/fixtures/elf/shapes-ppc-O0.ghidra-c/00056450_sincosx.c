
void sincosx(compiler_rt_f80__struct_2_Abi *x,compiler_rt_f80__struct_2_Abi *r_sin,
            compiler_rt_f80__struct_2_Abi *r_cos)

{
  compiler_rt_comparef_Order cVar1;
  uint uVar2;
  compiler_rt_f80__struct_2_Abi *a;
  ushort uVar3;
  undefined4 *in_stack_0000000c;
  undefined4 *in_stack_00000010;
  compiler_rt_f80__struct_2_Abi *local_230;
  compiler_rt_f80__struct_2_Abi *local_22c;
  ushort local_228;
  compiler_rt_f80__struct_2_Abi *local_220;
  compiler_rt_f80__struct_2_Abi *local_21c;
  ushort local_218;
  compiler_rt_f80__struct_2_Abi **local_20c;
  compiler_rt_f80__struct_2_Abi *local_208;
  compiler_rt_f80__struct_2_Abi *local_204;
  ushort local_200;
  compiler_rt_f80__struct_2_Abi *local_1fe;
  undefined2 local_1fa;
  compiler_rt_f80__struct_2_Abi *local_1f8;
  compiler_rt_f80__struct_2_Abi *local_1f4;
  ushort local_1f0;
  compiler_rt_f80__struct_2_Abi *local_1e8 [4];
  compiler_rt_f80__struct_2_Abi local_1d8;
  compiler_rt_f80__struct_2_Abi *local_1c8 [4];
  undefined1 local_1b8 [16];
  compiler_rt_f80__struct_2_Abi *local_1a8 [4];
  undefined1 local_198 [16];
  compiler_rt_f80__struct_2_Abi *local_188 [4];
  undefined1 local_178 [16];
  compiler_rt_f80__struct_2_Abi *local_168 [4];
  undefined1 local_158 [16];
  compiler_rt_f80__struct_2_Abi *local_148 [4];
  undefined1 local_138 [16];
  compiler_rt_f80__struct_2_Abi *local_128 [4];
  undefined1 local_118 [16];
  compiler_rt_f80__struct_2_Abi *local_108 [4];
  compiler_rt_f80__struct_2_Abi *local_f8 [3];
  byte local_eb;
  compiler_rt_f80__struct_2_Abi *local_e8 [4];
  compiler_rt_f80__struct_2_Abi *local_d8;
  compiler_rt_f80__struct_2_Abi *local_d4;
  ushort local_d0;
  undefined1 local_c8 [8];
  ushort local_c0;
  undefined2 uStack_be;
  undefined2 local_bc;
  undefined2 uStack_ba;
  undefined4 local_b8;
  undefined4 local_b4;
  undefined1 local_b0 [8];
  compiler_rt_f80__struct_2_Abi *local_a8;
  compiler_rt_f80__struct_2_Abi *local_a4;
  undefined4 local_98;
  undefined4 local_94;
  undefined1 local_90 [8];
  compiler_rt_f80__struct_2_Abi *local_88;
  compiler_rt_f80__struct_2_Abi *local_84;
  ushort local_80;
  compiler_rt_f80__struct_2_Abi *local_78;
  compiler_rt_f80__struct_2_Abi *local_74;
  undefined4 local_68;
  undefined4 local_64;
  undefined1 local_60 [8];
  compiler_rt_f80__struct_2_Abi *local_58;
  compiler_rt_f80__struct_2_Abi *local_54;
  ushort local_50;
  
                    /* Unresolved local var: f80 s@[???]
                       Unresolved local var: f80 c@[???] */
  uVar3 = (ushort)r_cos;
                    /* Unresolved local var: f80[2] y@[???]
                       Unresolved local var: f80 s@[???]
                       Unresolved local var: f80 c@[???]
                       Unresolved local var: u16 se@[???]
                       Unresolved local var: i32 n@[???] */
  uVar2 = (uint)r_cos & 0x7fff;
  local_d8 = x;
  local_d4 = r_sin;
  local_d0 = uVar3;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  if (uVar2 == 0x7fff) {
                    /* Unresolved local var: f80 result@[???] */
    __subxf3((compiler_rt_f80__struct_2_Abi *)&local_230,r_sin,x);
    local_1f8 = local_230;
    local_c8._4_4_ = local_22c;
    uVar3 = local_228;
  }
  else {
    a = r_sin;
    cVar1 = __cmpxf2(x,r_sin);
    if (cVar1 < eq) {
      if (uVar2 < 0x3fbf) {
        if (uVar2 == 0) {
          __mulxf3((compiler_rt_f80__struct_2_Abi *)&local_208,(compiler_rt_f80__struct_2_Abi *)0x0,
                   x);
          local_58 = (compiler_rt_f80__struct_2_Abi *)local_c8;
          uStack_ba = local_1fa;
          local_20c = &local_58;
          local_c8._4_4_ = local_204;
          local_c8._0_4_ = local_208;
          local_c0 = local_200;
          uStack_be = (undefined2)((uint)local_1fe >> 0x10);
          local_bc = SUB42(local_1fe,0);
          a = local_1fe;
        }
        __addxf3((compiler_rt_f80__struct_2_Abi *)&local_220,a,
                 (compiler_rt_f80__struct_2_Abi *)0x80000000);
        local_230 = local_220;
        local_1f8 = x;
        local_22c = r_sin;
        local_c8._4_4_ = local_21c;
        local_228 = local_218;
      }
      else {
                    /* Unresolved local var: f64 S2@[???]
                       Unresolved local var: f64 S3@[???]
                       Unresolved local var: f64 S4@[???]
                       Unresolved local var: f64 S5@[???]
                       Unresolved local var: f64 S6@[???]
                       Unresolved local var: f64 S7@[???]
                       Unresolved local var: f64 S8@[???] */
        __mulxf3((compiler_rt_f80__struct_2_Abi *)local_e8,a,x);
        __mulxf3((compiler_rt_f80__struct_2_Abi *)local_f8,a,local_e8[0]);
        __mulxf3((compiler_rt_f80__struct_2_Abi *)local_108,
                 (compiler_rt_f80__struct_2_Abi *)0xbc9b9750,local_e8[0]);
        __addxf3((compiler_rt_f80__struct_2_Abi *)local_118,local_108[0],
                 (compiler_rt_f80__struct_2_Abi *)0xd72175e8);
        __mulxf3((compiler_rt_f80__struct_2_Abi *)local_128,
                 (compiler_rt_f80__struct_2_Abi *)local_118._4_4_,local_e8[0]);
        __addxf3((compiler_rt_f80__struct_2_Abi *)local_138,local_128[0],
                 (compiler_rt_f80__struct_2_Abi *)0xb09215c8);
        __mulxf3((compiler_rt_f80__struct_2_Abi *)local_148,
                 (compiler_rt_f80__struct_2_Abi *)local_138._4_4_,local_e8[0]);
        __addxf3((compiler_rt_f80__struct_2_Abi *)local_158,local_148[0],
                 (compiler_rt_f80__struct_2_Abi *)0xd7322b27);
        __mulxf3((compiler_rt_f80__struct_2_Abi *)local_168,
                 (compiler_rt_f80__struct_2_Abi *)local_158._4_4_,local_e8[0]);
        __addxf3((compiler_rt_f80__struct_2_Abi *)local_178,local_168[0],
                 (compiler_rt_f80__struct_2_Abi *)0xb8ef1d2a);
        __mulxf3((compiler_rt_f80__struct_2_Abi *)local_188,
                 (compiler_rt_f80__struct_2_Abi *)local_178._4_4_,local_e8[0]);
        __addxf3((compiler_rt_f80__struct_2_Abi *)local_198,local_188[0],
                 (compiler_rt_f80__struct_2_Abi *)0xd00d00d0);
        __mulxf3((compiler_rt_f80__struct_2_Abi *)local_1a8,
                 (compiler_rt_f80__struct_2_Abi *)local_198._4_4_,local_e8[0]);
        __addxf3((compiler_rt_f80__struct_2_Abi *)local_1b8,local_1a8[0],
                 (compiler_rt_f80__struct_2_Abi *)0x88888888);
        __mulxf3((compiler_rt_f80__struct_2_Abi *)local_1c8,
                 (compiler_rt_f80__struct_2_Abi *)local_1b8._4_4_,local_e8[0]);
        __addxf3(&local_1d8,local_1c8[0],(compiler_rt_f80__struct_2_Abi *)0xaaaaaaaa);
        __mulxf3((compiler_rt_f80__struct_2_Abi *)local_1e8,
                 (compiler_rt_f80__struct_2_Abi *)(uint)local_eb,local_f8[0]);
        __addxf3((compiler_rt_f80__struct_2_Abi *)&local_1f8,local_1e8[0],x);
        cosx((f80 *)local_c8,(f80 *)&local_d8);
        local_230 = (compiler_rt_f80__struct_2_Abi *)local_c8._0_4_;
        local_22c = local_1f4;
        local_228 = local_c0;
        uVar3 = local_1f0;
      }
    }
    else {
      uVar2 = rem_pio2l__func_36((f80 *)&local_d8,(f80 (*) [2])local_c8);
      local_a8 = (compiler_rt_f80__struct_2_Abi *)local_c8._0_4_;
      local_a4 = (compiler_rt_f80__struct_2_Abi *)local_c8._4_4_;
      local_98 = local_b8;
      local_94 = local_b4;
      local_90._0_4_ = local_b0._0_4_;
      local_90._4_4_ = local_b0._4_4_;
      sinx((f80 *)&local_88,(i32)&local_a8,(f80 *)&local_98);
      local_74 = (compiler_rt_f80__struct_2_Abi *)local_c8._4_4_;
      local_78 = (compiler_rt_f80__struct_2_Abi *)local_c8._0_4_;
      local_68 = local_b8;
      local_64 = local_b4;
      local_60._0_4_ = local_b0._0_4_;
      local_60._4_4_ = local_b0._4_4_;
      cosx((f80 *)&local_58,(f80 *)&local_78);
      uVar2 = uVar2 & 3;
      local_230 = local_88;
      local_1f8 = local_88;
      local_22c = local_84;
      local_c8._4_4_ = local_84;
      if (uVar2 < 2) {
        if (uVar2 == 0) {
          local_230 = local_58;
          local_c8._4_4_ = local_54;
          local_228 = local_50;
          uVar3 = local_80;
        }
        else {
          local_228 = local_80 ^ 0x8000;
          local_1f8 = local_58;
          local_22c = local_54;
          uVar3 = local_50;
        }
      }
      else if (uVar2 == 2) {
        uVar3 = local_80 ^ 0x8000;
        local_228 = local_50 ^ 0x8000;
        local_230 = local_58;
        local_c8._4_4_ = local_54;
      }
      else {
        uVar3 = local_50 ^ 0x8000;
        local_1f8 = local_58;
        local_22c = local_54;
        local_228 = local_80;
      }
    }
  }
  *in_stack_0000000c = local_1f8;
  in_stack_0000000c[1] = local_22c;
  *(ushort *)(in_stack_0000000c + 2) = uVar3;
  *in_stack_00000010 = local_230;
  in_stack_00000010[1] = local_c8._4_4_;
  *(ushort *)(in_stack_00000010 + 2) = local_228;
  return;
}

