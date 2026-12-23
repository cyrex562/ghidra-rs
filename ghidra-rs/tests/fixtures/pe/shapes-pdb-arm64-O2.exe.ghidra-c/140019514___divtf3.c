
compiler_rt_f128__struct_0_Abi__struct_1
__divtf3(compiler_rt_f128__struct_0_Abi__struct_1 *param_1,
        compiler_rt_f128__struct_0_Abi__struct_1 *param_2)

{
  uint uVar1;
  undefined1 auVar2 [16];
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  undefined1 auVar21 [16];
  bool bVar22;
  ulonglong uVar23;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x2;
  ulonglong in_x3;
  ulonglong uVar24;
  ulonglong uVar25;
  ulonglong uVar26;
  ulonglong uVar27;
  ulonglong uVar28;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar29;
  uint uVar30;
  uint uVar31;
  int iVar32;
  int iVar33;
  longlong lVar34;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar35;
  ulonglong uVar36;
  ulonglong uVar37;
  ulonglong uVar38;
  int iVar39;
  longlong lVar40;
  ulonglong uVar41;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar42;
  ulonglong uVar43;
  ulonglong uVar44;
  ulonglong uVar45;
  ulonglong uVar46;
  ulonglong uVar47;
  ulonglong uVar48;
  ulonglong uVar49;
  ulonglong uVar50;
  ulonglong uVar51;
  ulonglong uVar52;
  ulonglong uVar53;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar54;
  
  uVar30 = (ushort)((ulonglong)param_2 >> 0x30) & 0x7fff;
  uVar31 = (ushort)(in_x3 >> 0x30) & 0x7fff;
  uVar23 = (in_x3 ^ (ulonglong)param_2) & 0x8000000000000000;
  pcVar35 = (compiler_rt_f128__struct_0_Abi__struct_1 *)((ulonglong)param_2 & 0xffffffffffff);
  pcVar29 = (compiler_rt_f128__struct_0_Abi__struct_1 *)(in_x3 & 0xffffffffffff);
  if ((0xffff8001 < uVar30 - 0x7fff) && (0xffff8001 < uVar31 - 0x7fff)) {
    iVar33 = 0;
LAB_14001956c:
    uVar28 = (ulonglong)pcVar29 | 0x1000000000000;
    uVar38 = (ulonglong)in_x2 >> 0x31;
    uVar43 = uVar38 | uVar28 << 0xf;
    uVar24 = ((ulonglong)pcVar29 & 0x1fffffffe0000 | 0x1000000000000) >> 0x11;
    uVar25 = (ulonglong)in_x2 >> 0x11 & 0xffffffff;
    uVar36 = 0x7504f333f9de6484 - uVar43;
    iVar33 = iVar33 + (uVar30 - uVar31);
    auVar2._8_8_ = 0;
    auVar2._0_8_ = uVar43;
    auVar12._8_8_ = 0;
    auVar12._0_8_ = uVar36;
    lVar40 = SUB168(auVar2 * auVar12,8);
    auVar3._8_8_ = 0;
    auVar3._0_8_ = -lVar40;
    auVar13._8_8_ = 0;
    auVar13._0_8_ = uVar36;
    uVar36 = -(lVar40 * uVar36) >> 0x3f | SUB168(auVar3 * auVar13,8) << 1;
    auVar4._8_8_ = 0;
    auVar4._0_8_ = uVar36;
    auVar14._8_8_ = 0;
    auVar14._0_8_ = uVar43;
    lVar40 = SUB168(auVar4 * auVar14,8);
    auVar5._8_8_ = 0;
    auVar5._0_8_ = uVar36;
    auVar15._8_8_ = 0;
    auVar15._0_8_ = -lVar40;
    uVar36 = -(lVar40 * uVar36) >> 0x3f | SUB168(auVar5 * auVar15,8) << 1;
    auVar6._8_8_ = 0;
    auVar6._0_8_ = uVar36;
    auVar16._8_8_ = 0;
    auVar16._0_8_ = uVar43;
    lVar40 = SUB168(auVar6 * auVar16,8);
    auVar7._8_8_ = 0;
    auVar7._0_8_ = uVar36;
    auVar17._8_8_ = 0;
    auVar17._0_8_ = -lVar40;
    uVar36 = -(lVar40 * uVar36) >> 0x3f | SUB168(auVar7 * auVar17,8) << 1;
    auVar8._8_8_ = 0;
    auVar8._0_8_ = uVar36;
    auVar18._8_8_ = 0;
    auVar18._0_8_ = uVar43;
    lVar40 = SUB168(auVar8 * auVar18,8);
    auVar9._8_8_ = 0;
    auVar9._0_8_ = uVar36;
    auVar19._8_8_ = 0;
    auVar19._0_8_ = -lVar40;
    uVar36 = -(lVar40 * uVar36) >> 0x3f | SUB168(auVar9 * auVar19,8) << 1;
    auVar10._8_8_ = 0;
    auVar10._0_8_ = uVar36;
    auVar20._8_8_ = 0;
    auVar20._0_8_ = uVar43;
    lVar40 = SUB168(auVar10 * auVar20,8);
    auVar11._8_8_ = 0;
    auVar11._0_8_ = uVar36;
    auVar21._8_8_ = 0;
    auVar21._0_8_ = -lVar40;
    uVar37 = (-(lVar40 * uVar36) >> 0x3f | SUB168(auVar11 * auVar21,8) << 1) - 1;
    uVar41 = uVar37 >> 0x20;
    uVar46 = uVar37 & 0xffffffff;
    uVar44 = (uVar37 & 0xffffffff) * (uVar38 | ((ulonglong)pcVar29 & 0x1ffff) << 0xf);
    uVar26 = uVar46 * uVar24;
    uVar27 = uVar41 * (uVar38 | ((ulonglong)pcVar29 & 0x1ffff) << 0xf);
    uVar48 = uVar46 * uVar25;
    uVar49 = uVar41 * ((longlong)in_x2 << 0xf & 0xffffffffU);
    uVar38 = uVar27 + uVar26;
    uVar25 = uVar41 * uVar25;
    uVar36 = uVar49 + uVar48;
    uVar43 = uVar25 + uVar44;
    uVar48 = uVar36 >> 0x20 | (ulonglong)CARRY8(uVar49,uVar48) << 0x20;
    uVar44 = (ulonglong)CARRY8(uVar25,uVar44);
    uVar25 = uVar43 + uVar48;
    if (CARRY8(uVar43,uVar48)) {
      uVar44 = uVar44 + 1;
    }
    uVar43 = uVar38 << 0x20;
    uVar48 = uVar25 + uVar43;
    if (CARRY8(uVar25,uVar43)) {
      uVar44 = uVar44 + 1;
    }
    bVar22 = CARRY8((uVar37 & 0xffffffff) * ((longlong)in_x2 << 0xf & 0xffffffffU),uVar36 << 0x20);
    lVar40 = uVar48 + bVar22;
    uVar49 = -lVar40;
    uVar24 = -((uVar38 >> 0x20 | (ulonglong)CARRY8(uVar27,uVar26) << 0x20) + uVar41 * uVar24 +
               uVar44 + (ulonglong)CARRY8(uVar48,(ulonglong)bVar22) + (ulonglong)(lVar40 != 0));
    uVar43 = (uVar49 & 0xffffffff) * uVar41;
    uVar27 = (uVar24 & 0xffffffff) * uVar41;
    uVar48 = (uVar24 >> 0x20) * uVar46;
    uVar46 = (uVar49 >> 0x20) * uVar46;
    uVar25 = (uVar24 & 0xffffffff) * (uVar37 & 0xffffffff);
    uVar38 = uVar27 + uVar48;
    uVar44 = (uVar49 >> 0x20) * uVar41;
    uVar36 = uVar43 + uVar46;
    uVar26 = uVar36 >> 0x20 | (ulonglong)CARRY8(uVar43,uVar46) << 0x20;
    uVar43 = uVar44 + uVar25;
    uVar44 = (ulonglong)CARRY8(uVar44,uVar25);
    uVar25 = uVar43 + uVar26;
    if (CARRY8(uVar43,uVar26)) {
      uVar44 = uVar44 + 1;
    }
    uVar43 = uVar38 << 0x20;
    uVar26 = uVar25 + uVar43;
    if (CARRY8(uVar25,uVar43)) {
      uVar44 = uVar44 + 1;
    }
    bVar22 = CARRY8((uVar49 & 0xffffffff) * (uVar37 & 0xffffffff),uVar36 << 0x20);
    uVar37 = (ulonglong)param_1 >> 0x3e;
    uVar46 = (longlong)pcVar35 << 2;
    uVar43 = uVar26 + bVar22;
    uVar47 = (ulonglong)param_1 >> 0x1e & 0xffffffff;
    uVar36 = uVar43 - 2;
    uVar49 = (ulonglong)pcVar35 >> 0x1e & 0xffffffff | 0x40000;
    uVar25 = (uVar36 & 0xffffffff) * (uVar37 | uVar46 & 0xffffffff);
    uVar45 = uVar36 >> 0x20;
    uVar50 = (longlong)param_1 << 2 & 0xffffffff;
    uVar26 = uVar44 + (uVar38 >> 0x20 | (ulonglong)CARRY8(uVar27,uVar48) << 0x20) +
                      (uVar24 >> 0x20) * uVar41 + (ulonglong)CARRY8(uVar26,(ulonglong)bVar22) + -1 +
             (ulonglong)(1 < uVar43);
    uVar43 = (uVar36 & 0xffffffff) * uVar49;
    uVar44 = (uVar36 & 0xffffffff) * uVar47;
    uVar51 = uVar37 | uVar46 & 0xffffffff;
    uVar52 = uVar26 >> 0x20;
    uVar48 = uVar45 * uVar50;
    uVar27 = uVar45 * uVar51;
    uVar50 = uVar50 * uVar52;
    uVar38 = uVar25 + uVar45 * uVar47;
    uVar41 = (uVar26 & 0xffffffff) * uVar49;
    uVar53 = (ulonglong)CARRY8(uVar25,uVar45 * uVar47);
    uVar24 = (uVar26 & 0xffffffff) * uVar47;
    uVar36 = uVar43 + uVar27;
    uVar51 = uVar51 * uVar52;
    uVar25 = (ulonglong)CARRY8(uVar43,uVar27);
    uVar43 = uVar36 + uVar50;
    if (CARRY8(uVar36,uVar50)) {
      uVar25 = uVar25 + 1;
    }
    uVar36 = uVar43 + uVar24;
    uVar27 = (uVar26 & 0xffffffff) * (uVar37 | uVar46 & 0xffffffff);
    uVar26 = (uVar26 & 0xffffffff) * ((longlong)param_1 << 2 & 0xffffffffU);
    if (CARRY8(uVar43,uVar24)) {
      uVar25 = uVar25 + 1;
    }
    uVar43 = uVar41 + uVar51;
    uVar24 = uVar47 * uVar52 + uVar45 * uVar49;
    uVar46 = (ulonglong)CARRY8(uVar47 * uVar52,uVar45 * uVar49);
    uVar37 = uVar24 + uVar27;
    uVar44 = uVar44 + uVar48 >> 0x20 | (ulonglong)CARRY8(uVar44,uVar48) << 0x20;
    if (CARRY8(uVar24,uVar27)) {
      uVar46 = uVar46 + 1;
    }
    uVar48 = uVar37 + uVar53 + (ulonglong)CARRY8(uVar38,uVar26);
    uVar27 = uVar36 >> 0x20 | uVar25 << 0x20;
    uVar45 = (ulonglong)CARRY8(uVar38 + uVar26,uVar44);
    uVar25 = uVar43 << 0x20;
    uVar24 = uVar48 + uVar25;
    uVar25 = uVar46 + uVar49 * uVar52 +
             (ulonglong)
             (CARRY8(uVar37,uVar53) || CARRY8(uVar37 + uVar53,(ulonglong)CARRY8(uVar38,uVar26))) +
             (uVar43 >> 0x20 | (ulonglong)CARRY8(uVar41,uVar51) << 0x20) +
             (ulonglong)CARRY8(uVar48,uVar25);
    uVar43 = uVar24 + uVar27;
    if (CARRY8(uVar24,uVar27)) {
      uVar25 = uVar25 + 1;
    }
    bVar22 = CARRY8(uVar38 + uVar26 + uVar44,uVar36 << 0x20);
    uVar38 = uVar43 + uVar45 + (ulonglong)bVar22;
    if (CARRY8(uVar43,uVar45) || CARRY8(uVar43 + uVar45,(ulonglong)bVar22)) {
      uVar25 = uVar25 + 1;
    }
    iVar32 = (int)((ulonglong)in_x2 >> 0x20);
    iVar39 = (int)(uVar28 >> 0x20);
    uVar30 = (uint)(uVar25 >> 0x20);
    if (uVar25 >> 0x31 == 0) {
      uVar44 = (uVar38 >> 0x20) * ((ulonglong)in_x2 & 0xffffffff);
      iVar33 = iVar33 + -1;
      uVar24 = (uVar38 & 0xffffffff) * ((ulonglong)in_x2 >> 0x20);
      uVar26 = (uVar38 & 0xffffffff) * ((ulonglong)in_x2 & 0xffffffff);
      uVar43 = uVar44 + uVar24;
      uVar36 = uVar43 << 0x20;
      lVar40 = uVar26 + uVar36;
      lVar34 = ((longlong)param_1 << 0x31) -
               ((uVar43 >> 0x20 | (ulonglong)CARRY8(uVar44,uVar24) << 0x20) +
                (uVar38 >> 0x20) * ((ulonglong)in_x2 >> 0x20) +
                (uVar38 & 0xffffffff) * ((ulonglong)pcVar29 & 0xffffffff) +
                (uVar25 & 0xffffffff) * ((ulonglong)in_x2 & 0xffffffff) +
                (ulonglong)CARRY8(uVar26,uVar36) +
                ((ulonglong)
                 ((int)uVar38 * iVar39 + (int)in_x2 * uVar30 + (int)(uVar38 >> 0x20) * (int)pcVar29
                 + iVar32 * (int)uVar25) << 0x20) + (ulonglong)(lVar40 != 0));
    }
    else {
      uVar44 = uVar38 >> 1;
      uVar37 = uVar44 | uVar25 << 0x3f;
      uVar27 = (uVar44 & 0xffffffff) * ((ulonglong)in_x2 >> 0x20);
      uVar24 = uVar25 >> 1;
      uVar25 = uVar25 >> 1;
      uVar41 = (uVar37 >> 0x20) * ((ulonglong)in_x2 & 0xffffffff);
      uVar43 = uVar41 + uVar27;
      uVar26 = (uVar44 & 0xffffffff) * ((ulonglong)in_x2 & 0xffffffff);
      uVar36 = uVar43 << 0x20;
      lVar40 = uVar26 + uVar36;
      lVar34 = ((longlong)param_1 << 0x30) -
               ((uVar43 >> 0x20 | (ulonglong)CARRY8(uVar41,uVar27) << 0x20) +
                (uVar37 >> 0x20) * ((ulonglong)in_x2 >> 0x20) +
                (uVar24 & 0xffffffff) * ((ulonglong)in_x2 & 0xffffffff) +
                (uVar44 & 0xffffffff) * ((ulonglong)pcVar29 & 0xffffffff) +
                ((ulonglong)
                 ((int)in_x2 * (uVar30 >> 1) + (int)(uVar38 >> 1) * iVar39 + iVar32 * (int)uVar25 +
                 (int)(uVar37 >> 0x20) * (int)pcVar29) << 0x20) + (ulonglong)CARRY8(uVar26,uVar36) +
               (ulonglong)(lVar40 != 0));
      uVar38 = uVar37;
    }
    if (0x3fff < iVar33) goto LAB_1400198fc;
    uVar36 = -lVar40;
    if (-0x3fff < iVar33) {
      uVar43 = uVar36 >> 0x3f | lVar34 << 1;
      uVar36 = uVar25 & 0xffffffffffff | (ulonglong)(iVar33 + 0x3fffU) << 0x30;
      uVar43 = (ulonglong)
               (CARRY8(uVar43,~uVar28) ||
               CARRY8(uVar43 + ~uVar28,
                      (ulonglong)
                      (in_x2 <= (compiler_rt_f128__struct_0_Abi__struct_1 *)(lVar40 * -2))));
      if (CARRY8(uVar38,uVar43)) {
        uVar36 = uVar36 + 1;
      }
      uVar23 = uVar36 | uVar23;
      in_x2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)(uVar38 + uVar43);
      goto LAB_140019a90;
    }
    if (iVar33 + 0x3fffU == 0) {
      uVar25 = uVar25 & 0xffffffffffff;
      uVar36 = ~(uVar36 >> 0x3f | lVar34 << 1);
      uVar36 = (ulonglong)
               (!CARRY8(uVar28,uVar36) &&
               !CARRY8(uVar28 + uVar36,
                       (ulonglong)
                       ((compiler_rt_f128__struct_0_Abi__struct_1 *)(lVar40 * -2) <= in_x2)));
      if (CARRY8(uVar38,uVar36)) {
        uVar25 = uVar25 + 1;
      }
      if (uVar25 >> 0x30 == 0) {
        uVar23 = uVar25 | uVar23;
        in_x2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)(uVar38 + uVar36);
      }
      else {
        uVar23 = uVar23 | 0x1000000000000;
        in_x2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
      }
      goto LAB_140019a90;
    }
    uVar31 = 2 - iVar33;
    uVar30 = uVar31 & 0x7f;
    if (uVar30 < 0x71) {
      uVar36 = ~(uVar36 >> 0x3f | lVar34 << 1);
      uVar36 = (ulonglong)
               (!CARRY8(uVar28,uVar36) &&
               !CARRY8(uVar28 + uVar36,
                       (ulonglong)
                       ((compiler_rt_f128__struct_0_Abi__struct_1 *)(lVar40 * -2) <= in_x2)));
      if (CARRY8(uVar38,uVar36)) {
        uVar25 = uVar25 + 1;
      }
      bVar22 = (uVar31 & 0x40) == 0;
      in_x2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)(uVar25 >> ((ulonglong)uVar30 & 0x3f));
      pcVar35 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
      if (bVar22) {
        pcVar35 = in_x2;
      }
      uVar23 = (ulonglong)pcVar35 & 0xffffffffffff | uVar23;
      if (bVar22) {
        in_x2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                ((uVar25 << 1) << ((ulonglong)~uVar31 & 0x3f) |
                uVar38 + uVar36 >> ((ulonglong)uVar30 & 0x3f));
      }
      goto LAB_140019a90;
    }
    goto LAB_1400199f0;
  }
  uVar38 = (ulonglong)param_2 & 0x7fffffffffffffff;
  if (0x7fff000000000000 < uVar38 ||
      CARRY8(uVar38 + 0x8000ffffffffffff,
             (ulonglong)(param_1 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0))) {
    uVar23 = (ulonglong)param_2 | 0x800000000000;
    in_x2 = param_1;
    goto LAB_140019a90;
  }
  uVar36 = in_x3 & 0x7fffffffffffffff;
  if (0x7fff000000000000 < uVar36 ||
      CARRY8(uVar36 + 0x8000ffffffffffff,
             (ulonglong)(in_x2 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0))) {
    uVar23 = in_x3 | 0x800000000000;
    goto LAB_140019a90;
  }
  if (param_1 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 && uVar38 == 0x7fff000000000000) {
    if (in_x2 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 && uVar36 == 0x7fff000000000000) {
LAB_1400199d8:
      in_x2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
      uVar23 = 0x7fff800000000000;
      goto LAB_140019a90;
    }
LAB_1400198fc:
    uVar23 = uVar23 | 0x7fff000000000000;
    in_x2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
  }
  else {
    if (in_x2 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 || uVar36 != 0x7fff000000000000) {
      if (param_1 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 || uVar38 != 0) {
        if (in_x2 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 || uVar36 != 0) {
          if (uVar38 >> 0x30 == 0) {
            iVar33 = (int)LZCOUNT(pcVar35);
            if (pcVar35 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) {
              iVar33 = (int)LZCOUNT(param_1) + 0x40;
            }
            uVar43 = (ulonglong)param_1 >> 1;
            uVar1 = iVar33 - 0xf;
            uVar38 = (longlong)pcVar35 << ((ulonglong)uVar1 & 0x3f);
            pcVar42 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                      ((longlong)param_1 << ((ulonglong)uVar1 & 0x3f));
            iVar33 = 1 - (uVar1 & 0xff);
            pcVar35 = pcVar42;
            param_1 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
            if ((uVar1 & 0x40) == 0) {
              pcVar35 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                        (uVar38 | uVar43 >> ((ulonglong)~uVar1 & 0x3f));
              param_1 = pcVar42;
            }
          }
          else {
            iVar33 = 0;
          }
          if (uVar36 >> 0x30 == 0) {
            iVar32 = (int)LZCOUNT(pcVar29);
            if (pcVar29 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) {
              iVar32 = (int)LZCOUNT(in_x2) + 0x40;
            }
            uVar36 = (ulonglong)in_x2 >> 1;
            uVar1 = iVar32 - 0xf;
            uVar38 = (longlong)pcVar29 << ((ulonglong)uVar1 & 0x3f);
            pcVar42 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                      ((longlong)in_x2 << ((ulonglong)uVar1 & 0x3f));
            pcVar29 = pcVar42;
            in_x2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
            if ((uVar1 & 0x40) == 0) {
              pcVar29 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                        (uVar38 | uVar36 >> ((ulonglong)~uVar1 & 0x3f));
              in_x2 = pcVar42;
            }
            iVar33 = iVar33 + (uVar1 & 0xff) + -1;
          }
          goto LAB_14001956c;
        }
        goto LAB_1400198fc;
      }
      if (in_x2 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 && uVar36 == 0)
      goto LAB_1400199d8;
    }
LAB_1400199f0:
    in_x2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
  }
LAB_140019a90:
  cVar54.hi = uVar23;
  cVar54.lo = (ulong64)in_x2;
  return cVar54;
}

