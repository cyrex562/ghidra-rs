
/* WARNING: Restarted to delay deadcode elimination for space: stack */

compiler_rt_f80__struct_2_Abi *
__sinx(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,compiler_rt_f80__struct_2_Abi *x)

{
  ushort uVar1;
  compiler_rt_f80__struct_2_Abi *pcVar2;
  compiler_rt_comparef_Order cVar3;
  uint uVar4;
  compiler_rt_f80__struct_2_Abi *in__r5;
  compiler_rt_f80__struct_2_Abi *in__r6;
  ushort in__r7;
  compiler_rt_f80__struct_2_Abi *pcVar5;
  compiler_rt_f80__struct_2_Abi *local_200;
  compiler_rt_f80__struct_2_Abi *local_1fc;
  u16 local_1f8;
  undefined1 local_1ec [20];
  compiler_rt_f80__struct_2_Abi local_1d8;
  compiler_rt_f80__struct_2_Abi *local_1c8;
  compiler_rt_f80__struct_2_Abi *local_1c4;
  u16 local_1c0;
  compiler_rt_f80__struct_2_Abi *local_1b8 [4];
  compiler_rt_f80__struct_2_Abi local_1a8;
  compiler_rt_f80__struct_2_Abi *local_198 [4];
  undefined1 local_188 [16];
  compiler_rt_f80__struct_2_Abi *local_178 [4];
  undefined1 local_168 [16];
  compiler_rt_f80__struct_2_Abi *local_158 [4];
  undefined1 local_148 [16];
  compiler_rt_f80__struct_2_Abi *local_138 [4];
  undefined1 local_128 [16];
  compiler_rt_f80__struct_2_Abi *local_118 [4];
  undefined1 local_108 [16];
  compiler_rt_f80__struct_2_Abi *local_f8 [4];
  undefined1 local_e8 [16];
  compiler_rt_f80__struct_2_Abi *local_d8 [4];
  compiler_rt_f80__struct_2_Abi *local_c8 [3];
  byte local_bb;
  compiler_rt_f80__struct_2_Abi *local_b8 [4];
  f80 local_a8;
  undefined4 local_98;
  undefined4 local_94;
  undefined1 local_90 [8];
  undefined4 local_88;
  undefined4 local_84;
  undefined1 local_80 [8];
  undefined1 local_78 [8];
  undefined1 local_70 [8];
  undefined4 local_68;
  undefined4 local_64;
  undefined1 local_60 [8];
  undefined1 local_58 [8];
  ushort local_50;
  
                    /* Unresolved local var: f80[2] y@[???]
                       Unresolved local var: u16 se@[???]
                       Unresolved local var: i32 n@[???] */
  uVar1 = in__r7 & 0x7fff;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  if (uVar1 == 0x7fff) {
    pcVar2 = __subxf3((compiler_rt_f80__struct_2_Abi *)&local_200,x,in__r5);
  }
  else {
    pcVar2 = in__r6;
    cVar3 = __cmpxf2(in__r5,in__r6);
    if (cVar3 < eq) {
      if (uVar1 < 0x3fdf) {
        if (uVar1 == 0) {
          __mulxf3((compiler_rt_f80__struct_2_Abi *)(local_1ec + 4),
                   (compiler_rt_f80__struct_2_Abi *)0x0,in__r5);
        }
        else {
          __addxf3(&local_1d8,(compiler_rt_f80__struct_2_Abi *)0x0,in__r5);
        }
        pcVar2 = (compiler_rt_f80__struct_2_Abi *)local_1ec;
        local_200 = in__r5;
        local_1fc = in__r6;
        local_1f8 = in__r7;
      }
      else {
                    /* Unresolved local var: f64 S2@[???]
                       Unresolved local var: f64 S3@[???]
                       Unresolved local var: f64 S4@[???]
                       Unresolved local var: f64 S5@[???]
                       Unresolved local var: f64 S6@[???]
                       Unresolved local var: f64 S7@[???]
                       Unresolved local var: f64 S8@[???] */
        __mulxf3((compiler_rt_f80__struct_2_Abi *)local_b8,pcVar2,in__r5);
        __mulxf3((compiler_rt_f80__struct_2_Abi *)local_c8,pcVar2,local_b8[0]);
        __mulxf3((compiler_rt_f80__struct_2_Abi *)local_d8,
                 (compiler_rt_f80__struct_2_Abi *)0xbc9b9750,local_b8[0]);
        __addxf3((compiler_rt_f80__struct_2_Abi *)local_e8,local_d8[0],
                 (compiler_rt_f80__struct_2_Abi *)0xd72175e8);
        __mulxf3((compiler_rt_f80__struct_2_Abi *)local_f8,
                 (compiler_rt_f80__struct_2_Abi *)local_e8._4_4_,local_b8[0]);
        __addxf3((compiler_rt_f80__struct_2_Abi *)local_108,local_f8[0],
                 (compiler_rt_f80__struct_2_Abi *)0xb09215c8);
        __mulxf3((compiler_rt_f80__struct_2_Abi *)local_118,
                 (compiler_rt_f80__struct_2_Abi *)local_108._4_4_,local_b8[0]);
        __addxf3((compiler_rt_f80__struct_2_Abi *)local_128,local_118[0],
                 (compiler_rt_f80__struct_2_Abi *)0xd7322b27);
        __mulxf3((compiler_rt_f80__struct_2_Abi *)local_138,
                 (compiler_rt_f80__struct_2_Abi *)local_128._4_4_,local_b8[0]);
        __addxf3((compiler_rt_f80__struct_2_Abi *)local_148,local_138[0],
                 (compiler_rt_f80__struct_2_Abi *)0xb8ef1d2a);
        __mulxf3((compiler_rt_f80__struct_2_Abi *)local_158,
                 (compiler_rt_f80__struct_2_Abi *)local_148._4_4_,local_b8[0]);
        __addxf3((compiler_rt_f80__struct_2_Abi *)local_168,local_158[0],
                 (compiler_rt_f80__struct_2_Abi *)0xd00d00d0);
        __mulxf3((compiler_rt_f80__struct_2_Abi *)local_178,
                 (compiler_rt_f80__struct_2_Abi *)local_168._4_4_,local_b8[0]);
        __addxf3((compiler_rt_f80__struct_2_Abi *)local_188,local_178[0],
                 (compiler_rt_f80__struct_2_Abi *)0x88888888);
        __mulxf3((compiler_rt_f80__struct_2_Abi *)local_198,
                 (compiler_rt_f80__struct_2_Abi *)local_188._4_4_,local_b8[0]);
        __addxf3(&local_1a8,local_198[0],(compiler_rt_f80__struct_2_Abi *)0xaaaaaaaa);
        __mulxf3((compiler_rt_f80__struct_2_Abi *)local_1b8,
                 (compiler_rt_f80__struct_2_Abi *)(uint)local_bb,local_c8[0]);
        pcVar2 = __addxf3((compiler_rt_f80__struct_2_Abi *)&local_1c8,local_1b8[0],in__r5);
        local_200 = local_1c8;
        local_1fc = local_1c4;
        local_1f8 = local_1c0;
      }
    }
    else {
      uVar4 = rem_pio2l__func_36(&local_a8,(f80 (*) [2])&local_98);
      uVar4 = uVar4 & 3;
      if (uVar4 < 2) {
        if (uVar4 == 0) {
          pcVar2 = (compiler_rt_f80__struct_2_Abi *)local_58;
          local_70._4_4_ = local_90._4_4_;
          local_70._0_4_ = local_90._0_4_;
          local_78._4_4_ = local_94;
          local_78._0_4_ = local_98;
          local_68 = local_88;
          local_64 = local_84;
          local_60._0_4_ = local_80._0_4_;
          local_60._4_4_ = local_80._4_4_;
          sinx((f80 *)pcVar2,(i32)local_78,(f80 *)&local_68);
        }
        else {
          pcVar2 = (compiler_rt_f80__struct_2_Abi *)local_58;
          local_70._4_4_ = local_90._4_4_;
          local_70._0_4_ = local_90._0_4_;
          local_78._4_4_ = local_94;
          local_78._0_4_ = local_98;
          local_68 = local_88;
          local_64 = local_84;
          local_60._0_4_ = local_80._0_4_;
          local_60._4_4_ = local_80._4_4_;
          cosx((f80 *)pcVar2,(f80 *)local_78);
        }
        pcVar5 = (compiler_rt_f80__struct_2_Abi *)(uint)local_50;
      }
      else {
        if (uVar4 == 2) {
          local_70._4_4_ = local_90._4_4_;
          local_70._0_4_ = local_90._0_4_;
          local_78._4_4_ = local_94;
          local_78._0_4_ = local_98;
          local_68 = local_88;
          local_64 = local_84;
          local_60._0_4_ = local_80._0_4_;
          local_60._4_4_ = local_80._4_4_;
          sinx((f80 *)local_58,(i32)local_78,(f80 *)&local_68);
        }
        else {
          local_70._4_4_ = local_90._4_4_;
          local_70._0_4_ = local_90._0_4_;
          local_78._4_4_ = local_94;
          local_78._0_4_ = local_98;
          local_68 = local_88;
          local_64 = local_84;
          local_60._0_4_ = local_80._0_4_;
          local_60._4_4_ = local_80._4_4_;
          cosx((f80 *)local_58,(f80 *)local_78);
        }
        pcVar2 = (compiler_rt_f80__struct_2_Abi *)(local_50 ^ 0x8000);
        pcVar5 = pcVar2;
      }
      local_1f8 = (u16)pcVar5;
      local_200 = (compiler_rt_f80__struct_2_Abi *)local_58._0_4_;
      local_1fc = (compiler_rt_f80__struct_2_Abi *)local_58._4_4_;
    }
  }
  *(compiler_rt_f80__struct_2_Abi **)((int)&__return_storage_ptr__->mantissa + 4) = local_1fc;
  *(compiler_rt_f80__struct_2_Abi **)&__return_storage_ptr__->mantissa = local_200;
  __return_storage_ptr__->exponent = local_1f8;
  return pcVar2;
}

