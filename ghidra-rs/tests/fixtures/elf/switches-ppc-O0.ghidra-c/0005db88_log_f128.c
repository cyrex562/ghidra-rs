
void log_f128(f128 *x)

{
  undefined4 uVar1;
  undefined4 uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  compiler_rt_comparef_Order cVar8;
  uint uVar9;
  longlong lVar7;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar10;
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
  uint uVar21;
  int iVar22;
  undefined4 uVar23;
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
  
  pcVar10 = (compiler_rt_f128__struct_0_Abi__struct_1 *)*in__r4;
  pcVar19 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in__r4[1];
  iVar22 = in__r4[3];
  pcVar12 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in__r4[2];
                    /* Unresolved local var: u128 remove_sign@[???] */
  if ((~(uint)pcVar10 & 0x7fff0000) == 0) {
    cVar8 = __cmptf2(pcVar10,pcVar19);
    if (cVar8 == eq) {
      cVar8 = __cmptf2(pcVar10,pcVar19);
      if (cVar8 == eq) goto LAB_0005dd8c;
      goto LAB_0005dc68;
    }
  }
  else {
LAB_0005dc68:
    cVar8 = __cmptf2(pcVar10,pcVar19);
    if (eq < cVar8) {
      cVar8 = __cmptf2((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ffee0fa,
                       (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfbc702a);
      if ((cVar8 < eq) && (cVar8 = __cmptf2(pcVar10,pcVar19), cVar8 < eq)) {
                    /* Unresolved local var: f64 v64@[???]
                       Unresolved local var: f64 p17@[???]
                       Unresolved local var: f64 p15@[???] */
        pcVar15 = __subtf3(pcVar10,pcVar19,pcVar12);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x40000000,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
        __divtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fff0000,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
        pcVar11 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
        pcVar13 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
        uVar23 = 0;
        pcVar10 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x40000000,
                           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
        pcVar16 = __multf3(pcVar10,pcVar11,pcVar13);
        pcVar10 = pcVar11;
        pcVar25 = pcVar13;
        pcVar17 = __multf3(pcVar16,pcVar11,pcVar13);
        pcVar24 = pcVar13;
        pcVar18 = __multf3(pcVar16,pcVar11,pcVar13);
        __trunctfdf2(pcVar17);
        a = (f64)(in_f1 * (in_f1 * 2.0165671588771828e-07 + 8.975685507554772e-07) +
                 4.06901044977428e-06);
        __extenddftf2(a);
        __multf3(pcVar17,pcVar10,pcVar25);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fef3b13,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xb13b0d27,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x6ace1c14);
        __multf3(pcVar17,pcVar10,pcVar25);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff1745d,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x1745d175,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x11eb1de5);
        __multf3(pcVar17,pcVar10,pcVar25);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff3c71c,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x71c71c71,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0xc710a5d4);
        __multf3(pcVar17,pcVar10,pcVar25);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff62492,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x49249249,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x2492495c);
        __multf3(pcVar17,pcVar10,pcVar25);
        __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff89999,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x99999999,
                 (compiler_rt_f128__struct_0_Abi__struct_1 *)0x99999999);
        pcVar10 = pcVar11;
        pcVar25 = pcVar24;
        pcVar17 = __multf3(pcVar18,pcVar11,pcVar24);
        pcVar18 = __multf3(pcVar18,pcVar11,pcVar24);
        __multf3(pcVar18,pcVar11,pcVar24);
        __trunctfdf2(pcVar15);
        __extenddftf2(a);
        __subtf3(pcVar15,pcVar19,pcVar12);
        fVar26 = __trunctfdf2(pcVar16);
        pcVar16 = SUB84(fVar26,0);
        pcVar24 = __extenddftf2(a);
        __subtf3(pcVar15,pcVar19,pcVar12);
        pcVar12 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
        pcVar15 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
        pcVar19 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x40000000,
                           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
        __multf3(pcVar24,pcVar16,pcVar13);
        pcVar19 = __subtf3(pcVar19,pcVar12,pcVar15);
        __multf3(pcVar24,pcVar16,pcVar13);
        pcVar19 = __subtf3(pcVar19,pcVar12,pcVar15);
        pcVar19 = __multf3(pcVar19,pcVar12,pcVar15);
        __addtf3(pcVar17,pcVar10,pcVar25);
        __addtf3(pcVar19,pcVar12,pcVar15);
        pcVar10 = __addtf3(pcVar24,pcVar16,pcVar13);
        *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)x + 4) = pcVar16;
        *(compiler_rt_f128__struct_0_Abi__struct_1 **)x = pcVar10;
        *(undefined4 *)((int)x + 0xc) = uVar23;
        *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)x + 8) = pcVar13;
        return;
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
      if ((uint)pcVar10 >> 0x10 != 0) {
        pcVar25 = (compiler_rt_f128__struct_0_Abi__struct_1 *)(((uint)pcVar10 >> 0x10) - 0x3fff);
        uVar9 = (uint)pcVar10 & 0xffff;
        goto LAB_0005de58;
      }
                    /* Unresolved local var: u7 shift@[???]
                       Unresolved local var: i32 exp@[???]
                       Unresolved local var: f128 frac@[???] */
      if (pcVar10 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) {
        lVar7 = LZCOUNT(pcVar19) + 0x20;
        if (pcVar12 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) goto LAB_0005dd78;
LAB_0005ddcc:
        lVar20 = LZCOUNT(iVar22) + 0x20;
        if (pcVar19 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 &&
            pcVar10 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) goto LAB_0005dddc;
      }
      else {
        lVar7 = LZCOUNT(pcVar10);
        if (pcVar12 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) goto LAB_0005ddcc;
LAB_0005dd78:
        lVar20 = LZCOUNT(pcVar12);
        if (pcVar19 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 &&
            pcVar10 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) {
LAB_0005dddc:
          lVar7 = lVar20 + 0x40;
        }
      }
      uVar3 = (uint)(lVar7 + 0x71U);
      uVar5 = uVar3 & 0x1f;
      pcVar25 = (compiler_rt_f128__struct_0_Abi__struct_1 *)(-0x3ffe - (uVar3 & 0x7f));
      uVar21 = 0x20 - uVar5;
      uVar6 = (uint)(lVar7 + 0x71U >> 3) & 0xc;
      uVar3 = *(uint *)((int)local_b8 + uVar6 + 0xc);
      uVar9 = *(uint *)((int)local_b8 + uVar6 + 8);
      uVar4 = *(uint *)((int)local_b8 + uVar6 + 4);
      pcVar12 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                (uVar9 << uVar5 | uVar3 >> (uVar21 & 0x3f));
      pcVar19 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                (uVar4 << uVar5 | uVar9 >> (uVar21 & 0x3f));
      uVar9 = *(int *)((int)local_b8 + uVar6) << uVar5 | uVar4 >> (uVar21 & 0x3f);
      iVar22 = uVar3 << uVar5;
LAB_0005de58:
      pcVar24 = (compiler_rt_f128__struct_0_Abi__struct_1 *)(uVar9 | 0x3fff0000);
      local_88 = pcVar24;
      local_84 = pcVar19;
      local_80 = pcVar12;
      local_7c = iVar22;
      ldexp__func_39((f128 *)&local_78,(i32)&local_88);
      local_68[0] = roundq(local_78,local_74);
      __fixunstfsi(local_68[0]);
      ldexp__func_39(local_58,(i32)local_68);
      pcVar17 = pcVar12;
      pcVar18 = pcVar19;
      pcVar10 = __subtf3(pcVar24,pcVar19,pcVar12);
      pcVar10 = __addtf3(pcVar10,pcVar18,pcVar17);
      __addtf3(pcVar24,pcVar19,pcVar12);
      pcVar11 = __divtf3(pcVar10,pcVar18,pcVar17);
      pcVar10 = pcVar18;
      pcVar19 = pcVar17;
      pcVar12 = __multf3(pcVar11,pcVar18,pcVar17);
      __trunctfdf2(pcVar12);
      __extenddftf2((f64)(in_f1 * 8.87792571878277e-05 + 0.00043402777776353004));
      __multf3(pcVar12,pcVar10,pcVar19);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff62492,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x49249249,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x28947afb);
      __multf3(pcVar12,pcVar10,pcVar19);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff89999,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x99999999,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x99999961);
      __multf3(pcVar12,pcVar10,pcVar19);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ffb5555,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x55555555,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x55555555);
      pcVar15 = pcVar17;
      pcVar16 = pcVar18;
      pcVar10 = __multf3(pcVar11,pcVar18,pcVar17);
      pcVar13 = __multf3(pcVar10,pcVar16,pcVar15);
      pcVar12 = pcVar16;
      pcVar24 = pcVar15;
      pcVar25 = __floatsitf(pcVar25,(i32)pcVar16);
      pcVar10 = pcVar12;
      pcVar19 = pcVar24;
      pcVar14 = __multf3(pcVar25,pcVar12,pcVar24);
      pcVar14 = __addtf3(pcVar14,pcVar10,pcVar19);
      pcVar25 = __multf3(pcVar25,pcVar12,pcVar24);
      __addtf3(pcVar25,pcVar12,pcVar24);
      __addtf3(pcVar13,pcVar16,pcVar15);
      __addtf3(pcVar11,pcVar18,pcVar17);
      pcVar12 = __addtf3(pcVar14,pcVar10,pcVar19);
      *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)x + 4) = pcVar10;
      *(compiler_rt_f128__struct_0_Abi__struct_1 **)x = pcVar12;
      *(int *)((int)x + 0xc) = iVar22;
      *(compiler_rt_f128__struct_0_Abi__struct_1 **)((int)x + 8) = pcVar19;
      return;
    }
    cVar8 = __getf2(pcVar10,pcVar19);
    if (lt < cVar8) {
      in__r4 = &__anon_637542155;
      goto LAB_0005dd8c;
    }
  }
  in__r4 = &__anon_637542143;
LAB_0005dd8c:
  uVar23 = in__r4[3];
  uVar1 = in__r4[2];
  uVar2 = in__r4[1];
                    /* Unresolved local var: f128 y@[???] */
  *(undefined4 *)x = *in__r4;
  *(undefined4 *)((int)x + 4) = uVar2;
  *(undefined4 *)((int)x + 8) = uVar1;
  *(undefined4 *)((int)x + 0xc) = uVar23;
  return;
}

