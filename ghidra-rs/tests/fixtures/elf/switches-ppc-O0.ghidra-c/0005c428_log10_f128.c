
void log10_f128(f128 *x)

{
  undefined4 uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  compiler_rt_comparef_Order cVar9;
  uint uVar10;
  longlong lVar8;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar11;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar12;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar13;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar14;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar15;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar16;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar17;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar18;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar19;
  undefined4 *in__r4;
  longlong lVar20;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar21;
  uint uVar22;
  int iVar23;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar24;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar25;
  double in_f1;
  f64 a;
  f64 fVar26;
  int local_b8 [12];
  compiler_rt_f128__struct_0_Abi__struct_1 *local_88;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_84;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_80;
  int local_7c;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_78;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_74;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_68 [4];
  f128 local_58 [5];
  
  pcVar11 = (compiler_rt_f128__struct_0_Abi__struct_1 *)*in__r4;
  pcVar19 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in__r4[1];
  iVar23 = in__r4[3];
  pcVar13 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in__r4[2];
                    /* Unresolved local var: u128 remove_sign@[???] */
  if ((~(uint)pcVar11 & 0x7fff0000) == 0) {
    cVar9 = __cmptf2(pcVar11,pcVar19);
    if (cVar9 == eq) {
      cVar9 = __cmptf2(pcVar11,pcVar19);
      if (cVar9 == eq) goto LAB_0005c62c;
      goto LAB_0005c508;
    }
  }
  else {
LAB_0005c508:
    cVar9 = __cmptf2(pcVar11,pcVar19);
    if (eq < cVar9) {
      cVar9 = __cmptf2((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ffee0fa,
                       (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfbc702a);
      if ((cVar9 < eq) && (cVar9 = __cmptf2(pcVar11,pcVar19), cVar9 < eq)) {
                    /* Unresolved local var: f64 v64@[???]
                       Unresolved local var: f64 p17@[???]
                       Unresolved local var: f64 p15@[???] */
        pcVar16 = __subtf3(pcVar11,pcVar19,pcVar13);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x40000000,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
        __divtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fff0000,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
        pcVar14 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
        pcVar15 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
        iVar23 = 0;
        pcVar11 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x40000000,
                           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
        pcVar17 = __multf3(pcVar11,pcVar14,pcVar15);
        pcVar11 = pcVar14;
        pcVar25 = pcVar15;
        pcVar18 = __multf3(pcVar17,pcVar14,pcVar15);
        pcVar24 = pcVar14;
        pcVar21 = pcVar15;
        pcVar12 = __multf3(pcVar17,pcVar14,pcVar15);
        __trunctfdf2(pcVar18);
        a = (f64)(in_f1 * (in_f1 * 8.757839894876786e-08 + 3.898090687230025e-07) +
                 1.7671487851436388e-06);
        __extenddftf2(a);
        __multf3(pcVar18,pcVar11,pcVar25);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fee11ac,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x1e5a16d2,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xb0a95b2b);
        __multf3(pcVar18,pcVar11,pcVar25);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff0436e,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x526a7ec7,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x13bb11e1);
        __multf3(pcVar18,pcVar11,pcVar25);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff28b4d,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xf2f3f047,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xe65458a7);
        __multf3(pcVar18,pcVar11,pcVar25);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff4fc3f,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xa615105c,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x71550ca0);
        __multf3(pcVar18,pcVar11,pcVar25);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff763c6,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x2775250d,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x8288555f);
        __multf3(pcVar12,pcVar24,pcVar21);
        pcVar11 = __multf3(pcVar12,pcVar24,pcVar21);
        __multf3(pcVar11,pcVar24,pcVar21);
        __trunctfdf2(pcVar16);
        __extenddftf2(a);
        __subtf3(pcVar16,pcVar19,pcVar13);
        pcVar25 = pcVar15;
        fVar26 = __trunctfdf2(pcVar17);
        pcVar21 = SUB84(fVar26,0);
        pcVar11 = __extenddftf2(a);
        __subtf3(pcVar16,pcVar19,pcVar13);
        pcVar16 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
        pcVar18 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
        pcVar19 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x40000000,
                           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
        __multf3(pcVar11,pcVar21,pcVar25);
        pcVar19 = __subtf3(pcVar19,pcVar16,pcVar18);
        __multf3(pcVar11,pcVar21,pcVar25);
        pcVar19 = __subtf3(pcVar19,pcVar16,pcVar18);
        pcVar19 = __multf3(pcVar19,pcVar16,pcVar18);
        pcVar13 = __multf3(pcVar11,pcVar21,pcVar25);
        pcVar11 = __multf3(pcVar19,pcVar16,pcVar18);
        __multf3(pcVar17,pcVar14,pcVar15);
        pcVar24 = __addtf3(pcVar11,pcVar16,pcVar18);
        pcVar11 = pcVar21;
        pcVar19 = pcVar25;
        pcVar15 = __addtf3(pcVar13,pcVar21,pcVar25);
        pcVar13 = __subtf3(pcVar13,pcVar21,pcVar25);
        __addtf3(pcVar13,pcVar21,pcVar25);
        pcVar13 = __addtf3(pcVar24,pcVar16,pcVar18);
        __addtf3(pcVar13,pcVar16,pcVar18);
        goto LAB_0005cb28;
      }
                    /* Unresolved local var: f128 y@[???]
                       Unresolved local var: f128 F0@[???]
                       Unresolved local var: f128 F@[???]
                       Unresolved local var: math.frexp.Frexp(f128) ym@[???]
                       Unresolved local var: i32 m@[???]
                       Unresolved local var: usize j0@[???]
                       Unresolved local var: usize j@[???]
                       Unresolved local var: f64 v64@[???]
                       Unresolved local var: f64 p9@[???]
                       Unresolved local var: i32 uexp@[???]
                       Unresolved local var: i32 exp@[???]
                       Unresolved local var: f128 frac@[???] */
      if ((uint)pcVar11 >> 0x10 == 0) {
                    /* Unresolved local var: u7 shift@[???]
                       Unresolved local var: i32 exp@[???]
                       Unresolved local var: f128 frac@[???] */
        if (pcVar11 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) {
          lVar8 = LZCOUNT(pcVar19) + 0x20;
          if (pcVar13 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) goto LAB_0005c618;
LAB_0005c66c:
          lVar20 = LZCOUNT(iVar23) + 0x20;
          if (pcVar19 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 &&
              pcVar11 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) goto LAB_0005c67c;
        }
        else {
          lVar8 = LZCOUNT(pcVar11);
          if (pcVar13 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) goto LAB_0005c66c;
LAB_0005c618:
          lVar20 = LZCOUNT(pcVar13);
          if (pcVar19 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 &&
              pcVar11 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) {
LAB_0005c67c:
            lVar8 = lVar20 + 0x40;
          }
        }
        uVar4 = (uint)(lVar8 + 0x71U);
        uVar6 = uVar4 & 0x1f;
        pcVar25 = (compiler_rt_f128__struct_0_Abi__struct_1 *)(-0x3ffe - (uVar4 & 0x7f));
        uVar22 = 0x20 - uVar6;
        uVar7 = (uint)(lVar8 + 0x71U >> 3) & 0xc;
        uVar4 = *(uint *)((int)local_b8 + uVar7 + 0xc);
        uVar10 = *(uint *)((int)local_b8 + uVar7 + 8);
        uVar5 = *(uint *)((int)local_b8 + uVar7 + 4);
        pcVar13 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                  (uVar10 << uVar6 | uVar4 >> (uVar22 & 0x3f));
        pcVar19 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                  (uVar5 << uVar6 | uVar10 >> (uVar22 & 0x3f));
        uVar10 = *(int *)((int)local_b8 + uVar7) << uVar6 | uVar5 >> (uVar22 & 0x3f);
        iVar23 = uVar4 << uVar6;
      }
      else {
        pcVar25 = (compiler_rt_f128__struct_0_Abi__struct_1 *)(((uint)pcVar11 >> 0x10) - 0x3fff);
        uVar10 = (uint)pcVar11 & 0xffff;
      }
      pcVar24 = (compiler_rt_f128__struct_0_Abi__struct_1 *)(uVar10 | 0x3fff0000);
      local_88 = pcVar24;
      local_84 = pcVar19;
      local_80 = pcVar13;
      local_7c = iVar23;
      ldexp__func_39((f128 *)&local_78,(i32)&local_88);
      local_68[0] = roundq(local_78,local_74);
      __fixunstfsi(local_68[0]);
      ldexp__func_39(local_58,(i32)local_68);
      pcVar17 = pcVar13;
      pcVar18 = pcVar19;
      pcVar11 = __subtf3(pcVar24,pcVar19,pcVar13);
      pcVar11 = __addtf3(pcVar11,pcVar18,pcVar17);
      __addtf3(pcVar24,pcVar19,pcVar13);
      pcVar12 = __divtf3(pcVar11,pcVar18,pcVar17);
      pcVar11 = pcVar18;
      pcVar19 = pcVar17;
      pcVar13 = __multf3(pcVar12,pcVar18,pcVar17);
      __trunctfdf2(pcVar13);
      __extenddftf2((f64)(in_f1 * 3.8556341504143176e-05 + 0.000188495868875432));
      __multf3(pcVar13,pcVar11,pcVar19);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff4fc3f,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0xa615105c,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x784bbb08);
      __multf3(pcVar13,pcVar11,pcVar19);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff763c6,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x2775250d,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x8288552e);
      __multf3(pcVar13,pcVar11,pcVar19);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ffa287a,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x7636f435,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0xecc6f1cf);
      pcVar21 = pcVar17;
      pcVar16 = pcVar18;
      pcVar11 = __multf3(pcVar12,pcVar18,pcVar17);
      pcVar14 = __multf3(pcVar11,pcVar16,pcVar21);
      pcVar13 = pcVar16;
      pcVar24 = pcVar21;
      pcVar25 = __floatsitf(pcVar25,(i32)pcVar16);
      pcVar11 = pcVar13;
      pcVar19 = pcVar24;
      pcVar15 = __multf3(pcVar25,pcVar13,pcVar24);
      pcVar15 = __addtf3(pcVar15,pcVar11,pcVar19);
      pcVar25 = __multf3(pcVar25,pcVar13,pcVar24);
      __addtf3(pcVar25,pcVar13,pcVar24);
      pcVar13 = __multf3(pcVar12,pcVar18,pcVar17);
      __addtf3(pcVar14,pcVar16,pcVar21);
      __addtf3(pcVar13,pcVar18,pcVar17);
LAB_0005cb28:
      pcVar13 = __addtf3(pcVar15,pcVar11,pcVar19);
      *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)x + 4) = pcVar11;
      *(compiler_rt_f128__struct_0_Abi__struct_1 **)x = pcVar13;
      *(int *)((int)x + 0xc) = iVar23;
      *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)x + 8) = pcVar19;
      return;
    }
    cVar9 = __getf2(pcVar11,pcVar19);
    if (lt < cVar9) {
      in__r4 = &__anon_637542155;
      goto LAB_0005c62c;
    }
  }
  in__r4 = &__anon_637542143;
LAB_0005c62c:
  uVar1 = in__r4[3];
  uVar2 = in__r4[2];
  uVar3 = in__r4[1];
                    /* Unresolved local var: f128 y@[???] */
  *(undefined4 *)x = *in__r4;
  *(undefined4 *)((int)x + 4) = uVar3;
  *(undefined4 *)((int)x + 8) = uVar2;
  *(undefined4 *)((int)x + 0xc) = uVar1;
  return;
}

