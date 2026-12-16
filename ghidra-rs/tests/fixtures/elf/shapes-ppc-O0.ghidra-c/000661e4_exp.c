
void exp(f128 *x)

{
  int iVar1;
  compiler_rt_comparef_Order cVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar4;
  uint uVar5;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar6;
  compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar7;
  compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr___00;
  compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr___01;
  compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr___02;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar8;
  undefined4 *in__r4;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar9;
  compiler_rt_f128__struct_0_Abi__struct_1 *a;
  compiler_rt_f128__struct_0_Abi__struct_1 *a_00;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar10;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar11;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar12;
  compiler_rt_f128__struct_0_Abi__struct_1 *b;
  compiler_rt_f128__struct_0_Abi__struct_1 *b_00;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar13;
  undefined4 uVar14;
  undefined4 uVar15;
  undefined4 uVar16;
  double in_f1;
  f64 a_01;
  undefined4 local_70;
  undefined4 local_6c;
  undefined4 local_68;
  undefined4 local_64;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_60;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_5c;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_58;
  undefined4 local_54;
  
  pcVar3 = (compiler_rt_f128__struct_0_Abi__struct_1 *)*in__r4;
  pcVar9 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in__r4[1];
  pcVar11 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in__r4[2];
                    /* Unresolved local var: u128 remove_sign@[???] */
  if ((~(uint)pcVar3 & 0x7fff0000) == 0) {
    cVar2 = __cmptf2(pcVar3,pcVar9);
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
    uVar15 = in__r4[2];
    *(undefined4 *)((int)x + 0xc) = in__r4[3];
    *(undefined4 *)((int)x + 8) = uVar15;
    local_6c = in__r4[1];
    local_70 = *in__r4;
  }
  else {
    cVar2 = __getf2((compiler_rt_f128__struct_0_Abi__struct_1 *)((uint)pcVar3 & 0x7fffffff),pcVar9);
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
    cVar2 = __cmptf2((compiler_rt_f128__struct_0_Abi__struct_1 *)((uint)pcVar3 & 0x7fffffff),pcVar9)
    ;
    if (cVar2 < eq) {
      uVar15 = 0;
      uVar14 = 0;
      uVar16 = 0;
      pcVar3 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fff0000,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
      *(undefined4 *)((int)x + 4) = uVar15;
      *(compiler_rt_f128__struct_0_Abi__struct_1 **)x = pcVar3;
      *(undefined4 *)((int)x + 0xc) = uVar16;
      *(undefined4 *)((int)x + 8) = uVar14;
      return;
    }
                    /* Unresolved local var: i32 ni@[???]
                       Unresolved local var: i32 n1@[???]
                       Unresolved local var: i32 m@[???] */
    pcVar3 = __multf3(pcVar3,pcVar9,pcVar11);
    pcVar4 = roundq(pcVar3,pcVar9);
    uVar5 = __fixtfsi(pcVar4);
    __multf3(pcVar4,pcVar9,pcVar11);
    pcVar3 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in__r4[1];
    pcVar10 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in__r4[2];
    pcVar6 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)*in__r4,pcVar3,pcVar10);
    __return_storage_ptr__ = __multf3(pcVar4,pcVar9,pcVar11);
    pcVar8 = pcVar3;
    pcVar13 = pcVar10;
                    /* Unresolved local var: f64 a8@[???]
                       Unresolved local var: f64 a9@[???]
                       Unresolved local var: f64 a10@[???]
                       Unresolved local var: f64 a11@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 ss@[???]
                       Unresolved local var: f64 a10_11@[???]
                       Unresolved local var: f64 a8_9@[???]
                       Unresolved local var: f64 a8_11@[???] */
    pcVar7 = __addtf3(pcVar6,pcVar3,pcVar10);
    __trunctfdf2(pcVar7);
    pcVar4 = pcVar8;
    pcVar12 = pcVar13;
    __return_storage_ptr___00 = __multf3(pcVar7,pcVar8,pcVar13);
    a_01 = (f64)(in_f1 * 2.7557319223981314e-06 + 2.4801587301583375e-05 +
                in_f1 * in_f1 * (in_f1 * 2.505212251285768e-08 + 2.7557334529014434e-07));
    __multf3(pcVar7,pcVar8,pcVar13);
    a = (compiler_rt_f128__struct_0_Abi__struct_1 *)0xc16c16c1;
    b = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x6c17884f;
    __return_storage_ptr___01 =
         __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff56c16,
                  (compiler_rt_f128__struct_0_Abi__struct_1 *)0xc16c16c1,
                  (compiler_rt_f128__struct_0_Abi__struct_1 *)0x6c17884f);
    __multf3(pcVar7,pcVar8,pcVar13);
    a_00 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x55555555;
    b_00 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x55555555;
    __return_storage_ptr___02 =
         __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ffa5555,
                  (compiler_rt_f128__struct_0_Abi__struct_1 *)0x55555555,
                  (compiler_rt_f128__struct_0_Abi__struct_1 *)0x55555555);
    __multf3(pcVar7,pcVar8,pcVar13);
    pcVar13 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
    pcVar7 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
    pcVar8 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ffe0000,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
    __extenddftf2(a_01);
    __multf3(__return_storage_ptr___00,pcVar4,pcVar12);
    __addtf3(__return_storage_ptr___01,a,b);
    __multf3(__return_storage_ptr___00,pcVar4,pcVar12);
    __addtf3(__return_storage_ptr___02,a_00,b_00);
    __multf3(__return_storage_ptr___00,pcVar4,pcVar12);
    __addtf3(pcVar8,pcVar13,pcVar7);
    __multf3(__return_storage_ptr___00,pcVar4,pcVar12);
    __addtf3(__return_storage_ptr__,pcVar9,pcVar11);
    __addtf3(pcVar6,pcVar3,pcVar10);
                    /* Unresolved local var: f128 x@[???]
                       Unresolved local var: f128 sj_hi@[???]
                       Unresolved local var: f128 sj_lo@[???] */
    iVar1 = (uVar5 & 0x3f) * 0x20;
    pcVar3 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)(compiler_rt_exp_f128_exp2_tab + iVar1);
    pcVar9 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)
              (compiler_rt_exp_f128_exp2_tab + iVar1 + 4);
    pcVar11 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)
               (compiler_rt_exp_f128_exp2_tab + iVar1 + 8);
    uVar15 = *(undefined4 *)(compiler_rt_exp_f128_exp2_tab + iVar1 + 0xc);
    pcVar10 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)
               (compiler_rt_exp_f128_exp2_tab + iVar1 + 0x10);
    pcVar4 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)
              (compiler_rt_exp_f128_exp2_tab + iVar1 + 0x14);
    pcVar12 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)
               (compiler_rt_exp_f128_exp2_tab + iVar1 + 0x18);
    pcVar8 = pcVar9;
    pcVar13 = pcVar11;
    pcVar6 = __addtf3(pcVar3,pcVar9,pcVar11);
    __multf3(pcVar6,pcVar8,pcVar13);
    __addtf3(pcVar10,pcVar4,pcVar12);
    local_60 = __addtf3(pcVar3,pcVar9,pcVar11);
    local_5c = pcVar9;
    local_58 = pcVar11;
    local_54 = uVar15;
    ldexp__func_39((f128 *)&local_70,(i32)&local_60);
    *(undefined4 *)((int)x + 0xc) = local_64;
    *(undefined4 *)((int)x + 8) = local_68;
  }
  *(undefined4 *)((int)x + 4) = local_6c;
  *(undefined4 *)x = local_70;
  return;
}

