
/* WARNING: Removing unreachable block (ram,0x0004dfb8) */
/* WARNING: Removing unreachable block (ram,0x0004dfc4) */

i32 rem_pio2l__func_36(f80 *x,f80 (*y) [2])

{
  ushort uVar1;
  undefined4 uVar2;
  uint uVar3;
  compiler_rt_comparef_Order cVar4;
  i32 iVar5;
  compiler_rt_f80__struct_2_Abi *pcVar6;
  double *pdVar7;
  compiler_rt_f80__struct_2_Abi *b;
  double dVar8;
  f64 a;
  uint local_380;
  compiler_rt_f80__struct_2_Abi *local_35c;
  compiler_rt_f80__struct_2_Abi *local_32c;
  compiler_rt_f80__struct_2_Abi local_328;
  compiler_rt_f80__struct_2_Abi *local_318 [3];
  byte local_30b;
  compiler_rt_f80__struct_2_Abi local_308;
  compiler_rt_f80__struct_2_Abi *local_2f8 [4];
  undefined1 local_2e8 [16];
  compiler_rt_f80__struct_2_Abi *local_2d8 [3];
  byte local_2cb;
  compiler_rt_f80__struct_2_Abi *local_2c8 [4];
  compiler_rt_f80__struct_2_Abi *local_2b8 [3];
  byte local_2a9;
  undefined1 local_2a8 [16];
  compiler_rt_f80__struct_2_Abi local_298;
  compiler_rt_f80__struct_2_Abi local_288;
  undefined1 local_278 [16];
  compiler_rt_f80__struct_2_Abi *local_268 [3];
  byte local_25b;
  compiler_rt_f80__struct_2_Abi *local_258 [4];
  compiler_rt_f80__struct_2_Abi *local_248 [3];
  byte local_23b;
  byte local_239;
  undefined1 local_238 [16];
  compiler_rt_f80__struct_2_Abi local_228;
  compiler_rt_f80__struct_2_Abi local_218;
  compiler_rt_f80__struct_2_Abi *local_208 [3];
  byte local_1fb;
  byte local_1f9;
  undefined1 local_1f8 [16];
  compiler_rt_f80__struct_2_Abi *local_1e8 [3];
  byte local_1db;
  compiler_rt_f80__struct_2_Abi *local_1d8 [3];
  byte local_1cb;
  compiler_rt_f80__struct_2_Abi *local_1c8;
  compiler_rt_f80__struct_2_Abi *local_1c4;
  compiler_rt_f80__struct_2_Abi *local_1b8;
  compiler_rt_f80__struct_2_Abi *local_1b4;
  compiler_rt_f80__struct_2_Abi local_1a8;
  compiler_rt_f80__struct_2_Abi *local_198 [3];
  byte local_18b;
  byte local_189;
  undefined1 local_188 [16];
  compiler_rt_f80__struct_2_Abi *local_178 [3];
  byte local_16b;
  byte local_169;
  compiler_rt_f80__struct_2_Abi *local_168 [3];
  byte local_15b;
  compiler_rt_f80__struct_2_Abi *local_158 [3];
  byte local_14b;
  compiler_rt_f80__struct_2_Abi local_148;
  undefined4 local_138;
  undefined4 local_134;
  undefined2 local_130;
  undefined4 local_12e;
  undefined2 local_12a;
  undefined4 local_128;
  undefined4 local_124;
  ushort local_120;
  undefined4 local_118;
  undefined4 local_114;
  ushort local_110;
  undefined1 local_10e;
  undefined1 local_10d;
  undefined1 local_10c;
  undefined1 local_10b;
  undefined1 local_10a;
  undefined1 local_109;
  undefined4 local_108;
  uint uStack_104;
  undefined4 local_100;
  uint uStack_fc;
  compiler_rt_f80__struct_2_Abi *local_f8 [4];
  compiler_rt_f80__struct_2_Abi *local_e8 [3];
  byte local_db;
  compiler_rt_f80__struct_2_Abi *local_d4;
  compiler_rt_f80__struct_2_Abi *local_c8 [4];
  compiler_rt_f80__struct_2_Abi *local_b8 [3];
  byte local_ab;
  compiler_rt_f80__struct_2_Abi *local_a4;
  compiler_rt_f80__struct_2_Abi *local_98;
  undefined4 local_94;
  undefined2 local_90;
  compiler_rt_f80__struct_2_Abi *local_88 [4];
  double local_78;
  double local_70;
  double local_68 [13];
  
                    /* Unresolved local var: f64[3] tx@[???]
                       Unresolved local var: f64[2] ty@[???]
                       Unresolved local var: u16 x_se@[???]
                       Unresolved local var: i32 ex@[???]
                       Unresolved local var: f80 z@[???]
                       Unresolved local var: usize i@[???]
                       Unresolved local var: f64 w@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: f64 r@[???] */
  local_98 = *(compiler_rt_f80__struct_2_Abi **)x;
  uVar1 = *(ushort *)((int)x + 8);
                    /* Unresolved local var: u32 rhs@[???] */
  local_94 = *(undefined4 *)((int)x + 4);
  uVar3 = uVar1 & 0x7fff;
  if (0x4018c90e < ((uVar1 & 0x7fff) << 0x10 | (uint)local_98 >> 0x10)) {
    if (uVar3 == 0x7fff) {
      __subxf3(&local_148,(compiler_rt_f80__struct_2_Abi *)(uint)*(byte *)((int)x + 0xd),local_98);
      *(undefined4 *)*y = local_148.mantissa._0_4_;
      *(u16 *)((int)*y + 8) = local_148.exponent;
      *(undefined4 *)((int)*y + 10) = local_148._10_4_;
      *(undefined2 *)((int)*y + 0xe) = local_148._14_2_;
      uVar2 = *(undefined4 *)*y;
      *(undefined4 *)((int)*y + 4) = local_148.mantissa._4_4_;
      *(undefined4 *)((int)*y + 0x14) = local_148.mantissa._4_4_;
      *(undefined4 *)((int)*y + 0x1c) = *(undefined4 *)((int)*y + 0xc);
      *(undefined4 *)(*y + 1) = uVar2;
      *(undefined4 *)((int)*y + 0x18) = *(undefined4 *)((int)*y + 8);
      return 0;
    }
                    /* Unresolved local var: i32 e@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u80 signBit@[???]
                       Unresolved local var: u80 absMask@[???] */
    local_90 = (undefined2)uVar3;
    ldexp__func_42((f80 *)local_88,(i32)&local_98);
    uStack_104 = __fixxfsi(local_88[0]);
    uStack_104 = uStack_104 ^ 0x80000000;
    local_108 = 0x43300000;
    dVar8 = 4503601774854144.0;
    local_78 = (double)CONCAT44(0x43300000,uStack_104) - 4503601774854144.0;
    __extenddfxf2((f64)local_78);
    __subxf3((compiler_rt_f80__struct_2_Abi *)local_b8,local_a4,local_88[0]);
    __mulxf3((compiler_rt_f80__struct_2_Abi *)local_c8,
             (compiler_rt_f80__struct_2_Abi *)(uint)local_ab,local_b8[0]);
    uStack_fc = __fixxfsi(local_c8[0]);
    uStack_fc = uStack_fc ^ 0x80000000;
    local_100 = 0x43300000;
    dVar8 = (double)CONCAT44(0x43300000,uStack_fc) - dVar8;
    local_70 = dVar8;
    __extenddfxf2((f64)dVar8);
    __subxf3((compiler_rt_f80__struct_2_Abi *)local_e8,local_d4,local_c8[0]);
    __mulxf3((compiler_rt_f80__struct_2_Abi *)local_f8,
             (compiler_rt_f80__struct_2_Abi *)(uint)local_db,local_e8[0]);
    __truncxfdf2(local_f8[0]);
    pdVar7 = local_68 + 1;
    local_68[0] = dVar8;
    do {
      pdVar7 = pdVar7 + -1;
    } while (*pdVar7 == 0.0);
    iVar5 = rem_pio2_large((i32)&local_78,(i32)(local_68 + 1),uVar3 - 0x4016);
    a = (f64)(local_68[2] - ((local_68[2] + local_68[1]) - local_68[1]));
    __extenddfxf2((f64)(local_68[2] + local_68[1]));
    if ((short)uVar1 < 0) {
      *(ushort *)((int)*y + 8) = local_110 ^ 0x8000;
      *(undefined4 *)*y = local_118;
      *(undefined4 *)((int)*y + 4) = local_114;
      __extenddfxf2(a);
      *(undefined4 *)((int)*y + 0x14) = local_124;
      *(ushort *)((int)*y + 0x18) = local_120 ^ 0x8000;
      *(undefined4 *)(*y + 1) = local_128;
      return -iVar5;
    }
    *(ushort *)((int)*y + 8) = local_110;
    *(undefined4 *)*y = local_118;
    *(undefined4 *)((int)*y + 4) = local_114;
    *(undefined1 *)((int)*y + 10) = local_10e;
    *(undefined1 *)((int)*y + 0xb) = local_10d;
    *(undefined1 *)((int)*y + 0xc) = local_10c;
    *(undefined1 *)((int)*y + 0xd) = local_10b;
    *(undefined1 *)((int)*y + 0xe) = local_10a;
    *(undefined1 *)((int)*y + 0xf) = local_109;
    __extenddfxf2(a);
    *(undefined4 *)(*y + 1) = local_138;
    *(undefined4 *)((int)*y + 0x14) = local_134;
    *(undefined2 *)((int)*y + 0x18) = local_130;
    *(undefined4 *)((int)*y + 0x1a) = local_12e;
    *(undefined2 *)((int)*y + 0x1e) = local_12a;
    return iVar5;
  }
                    /* Unresolved local var: i32 n@[???]
                       Unresolved local var: i32 ey@[???] */
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_158,
           (compiler_rt_f80__struct_2_Abi *)(uint)*(byte *)((int)x + 0xd),local_98);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_168,
           (compiler_rt_f80__struct_2_Abi *)(uint)local_14b,local_158[0]);
  __subxf3((compiler_rt_f80__struct_2_Abi *)local_178,
           (compiler_rt_f80__struct_2_Abi *)(uint)local_15b,local_168[0]);
                    /* Unresolved local var: i32 q@[???] */
  local_380 = __fixxfsi(local_178[0]);
  local_380 = local_380 & 0x7fffffff;
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_188,(compiler_rt_f80__struct_2_Abi *)0xc90fdaa2,
           local_178[0]);
  __subxf3((compiler_rt_f80__struct_2_Abi *)local_198,
           (compiler_rt_f80__struct_2_Abi *)local_188._4_4_,*(compiler_rt_f80__struct_2_Abi **)x);
  pcVar6 = (compiler_rt_f80__struct_2_Abi *)0x973dcb3b;
  __mulxf3(&local_1a8,(compiler_rt_f80__struct_2_Abi *)0x973dcb3b,local_178[0]);
  local_32c = (compiler_rt_f80__struct_2_Abi *)(uint)local_189;
  __subxf3((compiler_rt_f80__struct_2_Abi *)&local_1b8,pcVar6,local_198[0]);
  cVar4 = __cmpxf2(local_1b8,local_1b4);
  if (cVar4 < eq) {
    local_380 = local_380 - 1;
    __subxf3((compiler_rt_f80__struct_2_Abi *)local_1e8,
             (compiler_rt_f80__struct_2_Abi *)(uint)local_169,local_178[0]);
    pcVar6 = local_1e8[0];
    local_16b = local_1db;
  }
  else {
    __subxf3((compiler_rt_f80__struct_2_Abi *)&local_1c8,local_32c,local_198[0]);
    cVar4 = __gexf2(local_1c8,local_1c4);
    if (cVar4 < gt) {
      b = local_198[0];
      pcVar6 = local_178[0];
      goto LAB_0004d45c;
    }
    local_380 = local_380 + 1;
    __addxf3((compiler_rt_f80__struct_2_Abi *)local_1d8,
             (compiler_rt_f80__struct_2_Abi *)(uint)local_169,local_178[0]);
    pcVar6 = local_1d8[0];
    local_16b = local_1cb;
  }
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_1f8,(compiler_rt_f80__struct_2_Abi *)0xc90fdaa2,
           pcVar6);
  __subxf3((compiler_rt_f80__struct_2_Abi *)local_208,
           (compiler_rt_f80__struct_2_Abi *)local_1f8._4_4_,*(compiler_rt_f80__struct_2_Abi **)x);
  local_32c = (compiler_rt_f80__struct_2_Abi *)(uint)local_1f9;
  __mulxf3(&local_218,(compiler_rt_f80__struct_2_Abi *)0x973dcb3b,pcVar6);
  b = local_208[0];
  local_18b = local_1fb;
LAB_0004d45c:
  local_35c = (compiler_rt_f80__struct_2_Abi *)(uint)local_16b;
  __subxf3(&local_228,local_32c,b);
  *(undefined4 *)*y = local_228.mantissa._0_4_;
  *(undefined4 *)((int)*y + 4) = local_228.mantissa._4_4_;
  *(u16 *)((int)*y + 8) = local_228.exponent;
  *(undefined1 *)((int)*y + 10) = local_228._10_1_;
  *(undefined1 *)((int)*y + 0xb) = local_228._11_1_;
  *(undefined1 *)((int)*y + 0xc) = local_228._12_1_;
  *(undefined1 *)((int)*y + 0xd) = local_228._13_1_;
  *(undefined1 *)((int)*y + 0xe) = local_228._14_1_;
  *(undefined1 *)((int)*y + 0xf) = local_228._15_1_;
  if (0x16 < (int)(uVar3 - (local_228.exponent & 0x7fff))) {
                    /* Unresolved local var: i32 ey2@[???] */
    __mulxf3((compiler_rt_f80__struct_2_Abi *)local_238,(compiler_rt_f80__struct_2_Abi *)0x973dcb3b,
             pcVar6);
    __subxf3((compiler_rt_f80__struct_2_Abi *)local_248,
             (compiler_rt_f80__struct_2_Abi *)local_238._4_4_,b);
    local_32c = (compiler_rt_f80__struct_2_Abi *)(uint)local_239;
    __mulxf3((compiler_rt_f80__struct_2_Abi *)local_258,local_35c,pcVar6);
    __subxf3((compiler_rt_f80__struct_2_Abi *)local_268,
             (compiler_rt_f80__struct_2_Abi *)(uint)local_18b,b);
    __subxf3((compiler_rt_f80__struct_2_Abi *)local_278,
             (compiler_rt_f80__struct_2_Abi *)(uint)local_25b,local_268[0]);
    __subxf3(&local_288,(compiler_rt_f80__struct_2_Abi *)local_278._4_4_,local_258[0]);
    __subxf3(&local_298,(compiler_rt_f80__struct_2_Abi *)local_278._4_4_,local_248[0]);
    *(undefined4 *)*y = local_298.mantissa._0_4_;
    *(undefined4 *)((int)*y + 4) = local_298.mantissa._4_4_;
    *(u16 *)((int)*y + 8) = local_298.exponent;
    *(undefined1 *)((int)*y + 10) = local_298._10_1_;
    *(undefined1 *)((int)*y + 0xb) = local_298._11_1_;
    *(undefined1 *)((int)*y + 0xc) = local_298._12_1_;
    *(undefined1 *)((int)*y + 0xd) = local_298._13_1_;
    *(undefined1 *)((int)*y + 0xe) = local_298._14_1_;
    *(undefined1 *)((int)*y + 0xf) = local_298._15_1_;
    if ((int)(uVar3 - (local_298.exponent & 0x7fff)) < 0x3e) {
      b = local_248[0];
    }
    else {
      __mulxf3((compiler_rt_f80__struct_2_Abi *)local_2a8,
               (compiler_rt_f80__struct_2_Abi *)(uint)(byte)local_298._14_1_,pcVar6);
      __subxf3((compiler_rt_f80__struct_2_Abi *)local_2b8,
               (compiler_rt_f80__struct_2_Abi *)local_2a8._4_4_,local_248[0]);
      local_32c = (compiler_rt_f80__struct_2_Abi *)(uint)local_2a9;
      __mulxf3((compiler_rt_f80__struct_2_Abi *)local_2c8,local_35c,pcVar6);
      __subxf3((compiler_rt_f80__struct_2_Abi *)local_2d8,
               (compiler_rt_f80__struct_2_Abi *)(uint)local_23b,local_248[0]);
      __subxf3((compiler_rt_f80__struct_2_Abi *)local_2e8,
               (compiler_rt_f80__struct_2_Abi *)(uint)local_2cb,local_2d8[0]);
      __subxf3((compiler_rt_f80__struct_2_Abi *)local_2f8,
               (compiler_rt_f80__struct_2_Abi *)local_2e8._4_4_,local_2c8[0]);
      __subxf3(&local_308,local_2f8[0],local_2b8[0]);
      *(undefined4 *)*y = local_308.mantissa._0_4_;
      *(undefined4 *)((int)*y + 4) = local_308.mantissa._4_4_;
      *(u16 *)((int)*y + 8) = local_308.exponent;
      *(undefined1 *)((int)*y + 10) = local_308._10_1_;
      *(undefined1 *)((int)*y + 0xb) = local_308._11_1_;
      *(undefined1 *)((int)*y + 0xc) = local_308._12_1_;
      *(undefined1 *)((int)*y + 0xd) = local_308._13_1_;
      *(undefined1 *)((int)*y + 0xe) = local_308._14_1_;
      *(undefined1 *)((int)*y + 0xf) = local_308._15_1_;
      b = local_2b8[0];
    }
  }
  __subxf3((compiler_rt_f80__struct_2_Abi *)local_318,local_32c,b);
  __subxf3(&local_328,(compiler_rt_f80__struct_2_Abi *)(uint)local_30b,local_318[0]);
  *(undefined4 *)(*y + 1) = local_328.mantissa._0_4_;
  *(undefined4 *)((int)*y + 0x14) = local_328.mantissa._4_4_;
  *(u16 *)((int)*y + 0x18) = local_328.exponent;
  *(undefined4 *)((int)*y + 0x1a) = local_328._10_4_;
  *(undefined2 *)((int)*y + 0x1e) = local_328._14_2_;
  return local_380;
}

