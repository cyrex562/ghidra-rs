
void exp2(f128 *x)

{
  int iVar1;
  compiler_rt_comparef_Order cVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar4;
  uint uVar5;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar6;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar7;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar8;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar9;
  undefined4 *in__r4;
  compiler_rt_f128__struct_0_Abi__struct_1 *a;
  compiler_rt_f128__struct_0_Abi__struct_1 *a_00;
  compiler_rt_f128__struct_0_Abi__struct_1 *a_01;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar10;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar11;
  compiler_rt_f128__struct_0_Abi__struct_1 *b;
  compiler_rt_f128__struct_0_Abi__struct_1 *b_00;
  compiler_rt_f128__struct_0_Abi__struct_1 *b_01;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar12;
  undefined4 uVar13;
  undefined4 uVar14;
  undefined4 uVar15;
  double in_f1;
  f64 a_02;
  undefined4 local_70;
  undefined4 local_6c;
  undefined4 local_68;
  undefined4 local_64;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_60;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_5c;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_58;
  undefined4 local_54;
  
  pcVar3 = (compiler_rt_f128__struct_0_Abi__struct_1 *)*in__r4;
  pcVar10 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in__r4[1];
  pcVar12 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in__r4[2];
                    /* Unresolved local var: u128 remove_sign@[???] */
  if ((~(uint)pcVar3 & 0x7fff0000) == 0) {
    cVar2 = __cmptf2(pcVar3,pcVar10);
    if (cVar2 != eq) {
      *(undefined4 *)((int)x + 0xc) = 0;
      *(undefined4 *)((int)x + 8) = 0;
      *(undefined4 *)((int)x + 4) = 0;
      *(undefined4 *)x = 0x7fff8000;
      return;
    }
    if ((int)pcVar3 < 0) {
      in__r4 = &__anon_939529726;
    }
    uVar14 = in__r4[2];
    *(undefined4 *)((int)x + 0xc) = in__r4[3];
    *(undefined4 *)((int)x + 8) = uVar14;
    local_6c = in__r4[1];
    local_70 = *in__r4;
  }
  else {
    cVar2 = __getf2((compiler_rt_f128__struct_0_Abi__struct_1 *)((uint)pcVar3 & 0x7fffffff),pcVar10)
    ;
    if (eq < cVar2) {
      if ((int)pcVar3 < 0) {
        *(undefined4 *)((int)x + 0xc) = 0;
        *(undefined4 *)((int)x + 8) = 0;
        *(undefined4 *)((int)x + 4) = 0;
        *(undefined4 *)x = 0;
        return;
      }
      *(undefined4 *)((int)x + 0xc) = 0;
      *(undefined4 *)((int)x + 8) = 0;
      *(undefined4 *)((int)x + 4) = 0;
      *(undefined4 *)x = 0x7fff0000;
      return;
    }
    cVar2 = __cmptf2((compiler_rt_f128__struct_0_Abi__struct_1 *)((uint)pcVar3 & 0x7fffffff),pcVar10
                    );
    if (cVar2 < eq) {
      uVar14 = 0;
      uVar13 = 0;
      uVar15 = 0;
      pcVar3 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fff0000,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
      *(undefined4 *)((int)x + 4) = uVar14;
      *(compiler_rt_f128__struct_0_Abi__struct_1 **)x = pcVar3;
      *(undefined4 *)((int)x + 0xc) = uVar15;
      *(undefined4 *)((int)x + 8) = uVar13;
      return;
    }
                    /* Unresolved local var: i32 ni@[???]
                       Unresolved local var: i32 n1@[???]
                       Unresolved local var: i32 m@[???] */
    pcVar3 = __multf3(pcVar3,pcVar10,pcVar12);
    pcVar4 = roundq(pcVar3,pcVar10);
    uVar5 = __fixtfsi(pcVar4);
    __multf3(pcVar4,pcVar10,pcVar12);
    pcVar3 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in__r4[1];
    pcVar11 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in__r4[2];
    pcVar6 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)*in__r4,pcVar3,pcVar11);
    __multf3(pcVar4,pcVar10,pcVar12);
                    /* Unresolved local var: f64 a8@[???]
                       Unresolved local var: f64 a9@[???]
                       Unresolved local var: f64 a10@[???]
                       Unresolved local var: f64 a11@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 ss@[???]
                       Unresolved local var: f64 a10_11@[???]
                       Unresolved local var: f64 a8_9@[???]
                       Unresolved local var: f64 a8_11@[???] */
    pcVar4 = __addtf3(pcVar6,pcVar3,pcVar11);
    __trunctfdf2(pcVar4);
    pcVar10 = pcVar3;
    pcVar12 = pcVar11;
    pcVar6 = __multf3(pcVar4,pcVar3,pcVar11);
    a_02 = (f64)(in_f1 * 1.017808600923766e-07 + 1.321548679014168e-06 +
                in_f1 * in_f1 * (in_f1 * 4.445540987582123e-10 + 7.0549159308426e-09));
    __multf3(pcVar4,pcVar3,pcVar11);
    a = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x12f86c78;
    b = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x76f5c068;
    pcVar7 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff24309,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)0x12f86c78,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)0x76f5c068);
    __multf3(pcVar4,pcVar3,pcVar11);
    a_00 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0xb6fba4e7;
    b_00 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x729ccbbe;
    pcVar8 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff83b2a,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)0xb6fba4e7,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)0x729ccbbe);
    __multf3(pcVar4,pcVar3,pcVar11);
    a_01 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0xdff82c58;
    b_01 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0xea86f16b;
    pcVar9 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ffcebfb,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)0xdff82c58,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)0xea86f16b);
    __extenddftf2(a_02);
    __multf3(pcVar6,pcVar10,pcVar12);
    __addtf3(pcVar7,a,b);
    __multf3(pcVar6,pcVar10,pcVar12);
    __addtf3(pcVar8,a_00,b_00);
    __multf3(pcVar6,pcVar10,pcVar12);
    __addtf3(pcVar9,a_01,b_01);
    __multf3(pcVar4,pcVar3,pcVar11);
    __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ffe62e4,
             (compiler_rt_f128__struct_0_Abi__struct_1 *)0x2fefa39e,
             (compiler_rt_f128__struct_0_Abi__struct_1 *)0xf35793c7);
    __multf3(pcVar4,pcVar3,pcVar11);
                    /* Unresolved local var: f128 x@[???]
                       Unresolved local var: f128 sj_hi@[???]
                       Unresolved local var: f128 sj_lo@[???] */
    iVar1 = (uVar5 & 0x3f) * 0x20;
    pcVar3 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)(compiler_rt_exp_f128_exp2_tab + iVar1);
    pcVar10 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)
               (compiler_rt_exp_f128_exp2_tab + iVar1 + 4);
    pcVar12 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)
               (compiler_rt_exp_f128_exp2_tab + iVar1 + 8);
    uVar14 = *(undefined4 *)(compiler_rt_exp_f128_exp2_tab + iVar1 + 0xc);
    pcVar11 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)
               (compiler_rt_exp_f128_exp2_tab + iVar1 + 0x10);
    pcVar4 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)
              (compiler_rt_exp_f128_exp2_tab + iVar1 + 0x14);
    pcVar6 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)
              (compiler_rt_exp_f128_exp2_tab + iVar1 + 0x18);
    pcVar7 = pcVar10;
    pcVar8 = pcVar12;
    pcVar9 = __addtf3(pcVar3,pcVar10,pcVar12);
    __multf3(pcVar9,pcVar7,pcVar8);
    __addtf3(pcVar11,pcVar4,pcVar6);
    local_60 = __addtf3(pcVar3,pcVar10,pcVar12);
    local_5c = pcVar10;
    local_58 = pcVar12;
    local_54 = uVar14;
    ldexp__func_39((f128 *)&local_70,(i32)&local_60);
    *(undefined4 *)((int)x + 0xc) = local_64;
    *(undefined4 *)((int)x + 8) = local_68;
  }
  *(undefined4 *)((int)x + 4) = local_6c;
  *(undefined4 *)x = local_70;
  return;
}

