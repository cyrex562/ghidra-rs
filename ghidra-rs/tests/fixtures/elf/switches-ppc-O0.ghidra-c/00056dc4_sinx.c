
void sinx(f80 *x,i32 iy,f80 *y)

{
  compiler_rt_f80__struct_2_Abi *a;
  int in__r6;
  compiler_rt_f80__struct_2_Abi local_1e8;
  undefined1 local_1d8 [16];
  compiler_rt_f80__struct_2_Abi local_1c8;
  compiler_rt_f80__struct_2_Abi *local_1b8 [4];
  compiler_rt_f80__struct_2_Abi local_1a8;
  undefined1 local_198 [16];
  undefined1 local_188 [16];
  compiler_rt_f80__struct_2_Abi *local_178 [4];
  compiler_rt_f80__struct_2_Abi *local_168 [4];
  compiler_rt_f80__struct_2_Abi local_158;
  undefined1 local_148 [16];
  compiler_rt_f80__struct_2_Abi *local_138 [4];
  compiler_rt_f80__struct_2_Abi local_128;
  compiler_rt_f80__struct_2_Abi *local_118 [4];
  undefined1 local_108 [16];
  compiler_rt_f80__struct_2_Abi *local_f8 [4];
  undefined1 local_e8 [16];
  compiler_rt_f80__struct_2_Abi *local_d8 [4];
  undefined1 local_c8 [16];
  compiler_rt_f80__struct_2_Abi *local_b8 [4];
  undefined1 local_a8 [16];
  compiler_rt_f80__struct_2_Abi *local_98 [4];
  undefined1 local_88 [16];
  compiler_rt_f80__struct_2_Abi *local_78 [4];
  compiler_rt_f80__struct_2_Abi *local_68 [3];
  byte local_5b;
  compiler_rt_f80__struct_2_Abi *local_58 [3];
  byte local_4b;
  byte local_49;
  
                    /* Unresolved local var: f64 S2@[???]
                       Unresolved local var: f64 S3@[???]
                       Unresolved local var: f64 S4@[???]
                       Unresolved local var: f64 S5@[???]
                       Unresolved local var: f64 S6@[???]
                       Unresolved local var: f64 S7@[???]
                       Unresolved local var: f64 S8@[???] */
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_58,
           (compiler_rt_f80__struct_2_Abi *)(uint)*(byte *)(iy + 0xd),
           *(compiler_rt_f80__struct_2_Abi **)iy);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_68,*(compiler_rt_f80__struct_2_Abi **)(iy + 4),
           local_58[0]);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_78,(compiler_rt_f80__struct_2_Abi *)0xbc9b9750,
           local_58[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_88,local_78[0],
           (compiler_rt_f80__struct_2_Abi *)0xd72175e8);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_98,(compiler_rt_f80__struct_2_Abi *)local_88._4_4_
           ,local_58[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_a8,local_98[0],
           (compiler_rt_f80__struct_2_Abi *)0xb09215c8);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_b8,(compiler_rt_f80__struct_2_Abi *)local_a8._4_4_
           ,local_58[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_c8,local_b8[0],
           (compiler_rt_f80__struct_2_Abi *)0xd7322b27);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_d8,(compiler_rt_f80__struct_2_Abi *)local_c8._4_4_
           ,local_58[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_e8,local_d8[0],
           (compiler_rt_f80__struct_2_Abi *)0xb8ef1d2a);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_f8,(compiler_rt_f80__struct_2_Abi *)local_e8._4_4_
           ,local_58[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_108,local_f8[0],
           (compiler_rt_f80__struct_2_Abi *)0xd00d00d0);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_118,
           (compiler_rt_f80__struct_2_Abi *)local_108._4_4_,local_58[0]);
  __addxf3(&local_128,local_118[0],(compiler_rt_f80__struct_2_Abi *)0x88888888);
  if (in__r6 == 0) {
    __mulxf3((compiler_rt_f80__struct_2_Abi *)local_1b8,
             (compiler_rt_f80__struct_2_Abi *)(uint)local_49,local_58[0]);
    __addxf3(&local_1c8,local_1b8[0],(compiler_rt_f80__struct_2_Abi *)0xaaaaaaaa);
    __mulxf3((compiler_rt_f80__struct_2_Abi *)local_1d8,
             (compiler_rt_f80__struct_2_Abi *)(uint)local_5b,local_68[0]);
    __addxf3(&local_1e8,(compiler_rt_f80__struct_2_Abi *)local_1d8._4_4_,
             *(compiler_rt_f80__struct_2_Abi **)iy);
    local_1a8._15_1_ = local_1e8._15_1_;
    local_1a8._14_1_ = local_1e8._14_1_;
    local_1a8._13_1_ = local_1e8._13_1_;
    local_1a8._12_1_ = local_1e8._12_1_;
    local_1a8._11_1_ = local_1e8._11_1_;
    local_1a8._10_1_ = local_1e8._10_1_;
    local_1a8.exponent = local_1e8.exponent;
    local_1a8.mantissa._4_4_ = local_1e8.mantissa._4_4_;
    local_1a8.mantissa._0_4_ = local_1e8.mantissa._0_4_;
  }
  else {
    a = *(compiler_rt_f80__struct_2_Abi **)y;
    __mulxf3((compiler_rt_f80__struct_2_Abi *)local_138,a,
             (compiler_rt_f80__struct_2_Abi *)0x80000000);
    __mulxf3((compiler_rt_f80__struct_2_Abi *)local_148,a,local_68[0]);
    __subxf3(&local_158,(compiler_rt_f80__struct_2_Abi *)local_148._4_4_,local_138[0]);
    __mulxf3((compiler_rt_f80__struct_2_Abi *)local_168,
             (compiler_rt_f80__struct_2_Abi *)(uint)local_4b,local_58[0]);
    __subxf3((compiler_rt_f80__struct_2_Abi *)local_178,
             *(compiler_rt_f80__struct_2_Abi **)((int)y + 4),local_168[0]);
    __mulxf3((compiler_rt_f80__struct_2_Abi *)local_188,
             (compiler_rt_f80__struct_2_Abi *)(uint)local_5b,local_68[0]);
    __subxf3((compiler_rt_f80__struct_2_Abi *)local_198,
             (compiler_rt_f80__struct_2_Abi *)local_188._4_4_,local_178[0]);
    __subxf3(&local_1a8,(compiler_rt_f80__struct_2_Abi *)local_198._4_4_,
             *(compiler_rt_f80__struct_2_Abi **)iy);
  }
  *(undefined4 *)x = local_1a8.mantissa._0_4_;
  *(undefined4 *)((int)x + 4) = local_1a8.mantissa._4_4_;
  *(u16 *)((int)x + 8) = local_1a8.exponent;
  *(undefined1 *)((int)x + 10) = local_1a8._10_1_;
  *(undefined1 *)((int)x + 0xb) = local_1a8._11_1_;
  *(undefined1 *)((int)x + 0xc) = local_1a8._12_1_;
  *(undefined1 *)((int)x + 0xd) = local_1a8._13_1_;
  *(undefined1 *)((int)x + 0xe) = local_1a8._14_1_;
  *(undefined1 *)((int)x + 0xf) = local_1a8._15_1_;
  return;
}

