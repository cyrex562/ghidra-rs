
void cosx(f80 *x,f80 *y)

{
  compiler_rt_f80__struct_2_Abi *pcVar1;
  int in__r5;
  compiler_rt_f80__struct_2_Abi local_1b8;
  compiler_rt_f80__struct_2_Abi local_1a8;
  compiler_rt_f80__struct_2_Abi local_198;
  undefined1 local_188 [16];
  compiler_rt_f80__struct_2_Abi *local_178 [4];
  compiler_rt_f80__struct_2_Abi *local_168 [3];
  byte local_15b;
  compiler_rt_f80__struct_2_Abi *local_158 [3];
  byte local_14b;
  compiler_rt_f80__struct_2_Abi *local_148 [3];
  byte local_13b;
  compiler_rt_f80__struct_2_Abi local_138;
  compiler_rt_f80__struct_2_Abi local_128;
  undefined1 local_118 [16];
  compiler_rt_f80__struct_2_Abi *local_108 [4];
  undefined1 local_f8 [16];
  compiler_rt_f80__struct_2_Abi *local_e8 [4];
  undefined1 local_d8 [16];
  compiler_rt_f80__struct_2_Abi *local_c8 [4];
  undefined1 local_b8 [16];
  compiler_rt_f80__struct_2_Abi *local_a8 [4];
  undefined1 local_98 [16];
  compiler_rt_f80__struct_2_Abi *local_88 [4];
  undefined1 local_78 [16];
  compiler_rt_f80__struct_2_Abi *local_68 [4];
  compiler_rt_f80__struct_2_Abi *local_58 [22];
  
                    /* Unresolved local var: f64 C2@[???]
                       Unresolved local var: f64 C3@[???]
                       Unresolved local var: f64 C4@[???]
                       Unresolved local var: f64 C5@[???]
                       Unresolved local var: f64 C6@[???]
                       Unresolved local var: f64 C7@[???] */
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_58,
           (compiler_rt_f80__struct_2_Abi *)(uint)*(byte *)((int)y + 0xd),
           *(compiler_rt_f80__struct_2_Abi **)y);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_68,(compiler_rt_f80__struct_2_Abi *)0xd564ecd7,
           local_58[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_78,local_68[0],
           (compiler_rt_f80__struct_2_Abi *)0xc9c9a095);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_88,(compiler_rt_f80__struct_2_Abi *)local_78._4_4_
           ,local_58[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_98,local_88[0],
           (compiler_rt_f80__struct_2_Abi *)0x8f76c655);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_a8,(compiler_rt_f80__struct_2_Abi *)local_98._4_4_
           ,local_58[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_b8,local_a8[0],
           (compiler_rt_f80__struct_2_Abi *)0x93f27dbb);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_c8,(compiler_rt_f80__struct_2_Abi *)local_b8._4_4_
           ,local_58[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_d8,local_c8[0],
           (compiler_rt_f80__struct_2_Abi *)0xd00d00d0);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_e8,(compiler_rt_f80__struct_2_Abi *)local_d8._4_4_
           ,local_58[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_f8,local_e8[0],
           (compiler_rt_f80__struct_2_Abi *)0xb60b60b6);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_108,
           (compiler_rt_f80__struct_2_Abi *)local_f8._4_4_,local_58[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_118,local_108[0],
           (compiler_rt_f80__struct_2_Abi *)0xaaaaaaaa);
  pcVar1 = (compiler_rt_f80__struct_2_Abi *)local_118._4_4_;
  __mulxf3(&local_128,(compiler_rt_f80__struct_2_Abi *)local_118._4_4_,local_58[0]);
  __mulxf3(&local_138,pcVar1,(compiler_rt_f80__struct_2_Abi *)0x80000000);
  __subxf3((compiler_rt_f80__struct_2_Abi *)local_148,pcVar1,
           (compiler_rt_f80__struct_2_Abi *)0x80000000);
  __subxf3((compiler_rt_f80__struct_2_Abi *)local_158,local_148[0],
           (compiler_rt_f80__struct_2_Abi *)0x80000000);
  pcVar1 = (compiler_rt_f80__struct_2_Abi *)(uint)local_14b;
  __subxf3((compiler_rt_f80__struct_2_Abi *)local_168,
           (compiler_rt_f80__struct_2_Abi *)(uint)local_14b,local_158[0]);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_178,pcVar1,local_58[0]);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_188,
           *(compiler_rt_f80__struct_2_Abi **)(in__r5 + 4),*(compiler_rt_f80__struct_2_Abi **)y);
  __subxf3(&local_198,(compiler_rt_f80__struct_2_Abi *)local_188._4_4_,local_178[0]);
  __addxf3(&local_1a8,(compiler_rt_f80__struct_2_Abi *)(uint)local_15b,local_168[0]);
  __addxf3(&local_1b8,(compiler_rt_f80__struct_2_Abi *)(uint)local_13b,local_148[0]);
  *(undefined4 *)x = local_1b8.mantissa._0_4_;
  *(undefined4 *)((int)x + 4) = local_1b8.mantissa._4_4_;
  *(u16 *)((int)x + 8) = local_1b8.exponent;
  *(undefined1 *)((int)x + 10) = local_1b8._10_1_;
  *(undefined1 *)((int)x + 0xb) = local_1b8._11_1_;
  *(undefined1 *)((int)x + 0xc) = local_1b8._12_1_;
  *(undefined1 *)((int)x + 0xd) = local_1b8._13_1_;
  *(undefined1 *)((int)x + 0xe) = local_1b8._14_1_;
  *(undefined1 *)((int)x + 0xf) = local_1b8._15_1_;
  return;
}

