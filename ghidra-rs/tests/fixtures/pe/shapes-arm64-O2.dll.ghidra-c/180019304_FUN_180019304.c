
undefined1  [16]
FUN_180019304(ulonglong param_1,ulonglong param_2,ulonglong param_3,ulonglong param_4)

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
  ulonglong uVar24;
  ulonglong uVar25;
  ulonglong uVar26;
  ulonglong uVar27;
  ulonglong uVar28;
  ulonglong uVar29;
  ulonglong uVar30;
  uint uVar31;
  uint uVar32;
  int iVar33;
  int iVar34;
  longlong lVar35;
  ulonglong uVar36;
  ulonglong uVar37;
  ulonglong uVar38;
  int iVar39;
  longlong lVar40;
  ulonglong uVar41;
  ulonglong uVar42;
  ulonglong uVar43;
  ulonglong uVar44;
  ulonglong uVar45;
  ulonglong uVar46;
  ulonglong uVar47;
  ulonglong uVar48;
  ulonglong uVar49;
  ulonglong uVar50;
  undefined1 auVar51 [16];
  
  uVar31 = (ushort)(param_2 >> 0x30) & 0x7fff;
  uVar32 = (ushort)(param_4 >> 0x30) & 0x7fff;
  uVar23 = (param_4 ^ param_2) & 0x8000000000000000;
  uVar36 = param_2 & 0xffffffffffff;
  uVar29 = param_4 & 0xffffffffffff;
  if ((0xffff8001 < uVar31 - 0x7fff) && (0xffff8001 < uVar32 - 0x7fff)) {
    iVar34 = 0;
LAB_18001935c:
    uVar28 = uVar29 | 0x1000000000000;
    uVar30 = param_3 >> 0x31;
    uVar42 = uVar30 | uVar28 << 0xf;
    uVar24 = (uVar29 & 0x1fffffffe0000 | 0x1000000000000) >> 0x11;
    uVar25 = param_3 >> 0x11 & 0xffffffff;
    uVar37 = 0x7504f333f9de6484 - uVar42;
    iVar34 = iVar34 + (uVar31 - uVar32);
    auVar2._8_8_ = 0;
    auVar2._0_8_ = uVar42;
    auVar12._8_8_ = 0;
    auVar12._0_8_ = uVar37;
    lVar40 = SUB168(auVar2 * auVar12,8);
    auVar3._8_8_ = 0;
    auVar3._0_8_ = -lVar40;
    auVar13._8_8_ = 0;
    auVar13._0_8_ = uVar37;
    uVar37 = -(lVar40 * uVar37) >> 0x3f | SUB168(auVar3 * auVar13,8) << 1;
    auVar4._8_8_ = 0;
    auVar4._0_8_ = uVar37;
    auVar14._8_8_ = 0;
    auVar14._0_8_ = uVar42;
    lVar40 = SUB168(auVar4 * auVar14,8);
    auVar5._8_8_ = 0;
    auVar5._0_8_ = uVar37;
    auVar15._8_8_ = 0;
    auVar15._0_8_ = -lVar40;
    uVar37 = -(lVar40 * uVar37) >> 0x3f | SUB168(auVar5 * auVar15,8) << 1;
    auVar6._8_8_ = 0;
    auVar6._0_8_ = uVar37;
    auVar16._8_8_ = 0;
    auVar16._0_8_ = uVar42;
    lVar40 = SUB168(auVar6 * auVar16,8);
    auVar7._8_8_ = 0;
    auVar7._0_8_ = uVar37;
    auVar17._8_8_ = 0;
    auVar17._0_8_ = -lVar40;
    uVar37 = -(lVar40 * uVar37) >> 0x3f | SUB168(auVar7 * auVar17,8) << 1;
    auVar8._8_8_ = 0;
    auVar8._0_8_ = uVar37;
    auVar18._8_8_ = 0;
    auVar18._0_8_ = uVar42;
    lVar40 = SUB168(auVar8 * auVar18,8);
    auVar9._8_8_ = 0;
    auVar9._0_8_ = uVar37;
    auVar19._8_8_ = 0;
    auVar19._0_8_ = -lVar40;
    uVar37 = -(lVar40 * uVar37) >> 0x3f | SUB168(auVar9 * auVar19,8) << 1;
    auVar10._8_8_ = 0;
    auVar10._0_8_ = uVar37;
    auVar20._8_8_ = 0;
    auVar20._0_8_ = uVar42;
    lVar40 = SUB168(auVar10 * auVar20,8);
    auVar11._8_8_ = 0;
    auVar11._0_8_ = uVar37;
    auVar21._8_8_ = 0;
    auVar21._0_8_ = -lVar40;
    uVar38 = (-(lVar40 * uVar37) >> 0x3f | SUB168(auVar11 * auVar21,8) << 1) - 1;
    uVar41 = uVar38 >> 0x20;
    uVar45 = uVar38 & 0xffffffff;
    uVar43 = (uVar38 & 0xffffffff) * (uVar30 | (uVar29 & 0x1ffff) << 0xf);
    uVar26 = uVar45 * uVar24;
    uVar27 = uVar41 * (uVar30 | (uVar29 & 0x1ffff) << 0xf);
    uVar47 = uVar45 * uVar25;
    uVar48 = uVar41 * (param_3 << 0xf & 0xffffffff);
    uVar30 = uVar27 + uVar26;
    uVar25 = uVar41 * uVar25;
    uVar37 = uVar48 + uVar47;
    uVar42 = uVar25 + uVar43;
    uVar47 = uVar37 >> 0x20 | (ulonglong)CARRY8(uVar48,uVar47) << 0x20;
    uVar43 = (ulonglong)CARRY8(uVar25,uVar43);
    uVar25 = uVar42 + uVar47;
    if (CARRY8(uVar42,uVar47)) {
      uVar43 = uVar43 + 1;
    }
    uVar42 = uVar30 << 0x20;
    uVar47 = uVar25 + uVar42;
    if (CARRY8(uVar25,uVar42)) {
      uVar43 = uVar43 + 1;
    }
    bVar22 = CARRY8((uVar38 & 0xffffffff) * (param_3 << 0xf & 0xffffffff),uVar37 << 0x20);
    lVar40 = uVar47 + bVar22;
    uVar48 = -lVar40;
    uVar24 = -((uVar30 >> 0x20 | (ulonglong)CARRY8(uVar27,uVar26) << 0x20) + uVar41 * uVar24 +
               uVar43 + (ulonglong)CARRY8(uVar47,(ulonglong)bVar22) + (ulonglong)(lVar40 != 0));
    uVar42 = (uVar48 & 0xffffffff) * uVar41;
    uVar27 = (uVar24 & 0xffffffff) * uVar41;
    uVar47 = (uVar24 >> 0x20) * uVar45;
    uVar45 = (uVar48 >> 0x20) * uVar45;
    uVar25 = (uVar24 & 0xffffffff) * (uVar38 & 0xffffffff);
    uVar30 = uVar27 + uVar47;
    uVar43 = (uVar48 >> 0x20) * uVar41;
    uVar37 = uVar42 + uVar45;
    uVar26 = uVar37 >> 0x20 | (ulonglong)CARRY8(uVar42,uVar45) << 0x20;
    uVar42 = uVar43 + uVar25;
    uVar43 = (ulonglong)CARRY8(uVar43,uVar25);
    uVar25 = uVar42 + uVar26;
    if (CARRY8(uVar42,uVar26)) {
      uVar43 = uVar43 + 1;
    }
    uVar42 = uVar30 << 0x20;
    uVar26 = uVar25 + uVar42;
    if (CARRY8(uVar25,uVar42)) {
      uVar43 = uVar43 + 1;
    }
    bVar22 = CARRY8((uVar48 & 0xffffffff) * (uVar38 & 0xffffffff),uVar37 << 0x20);
    uVar25 = param_1 >> 0x3e;
    uVar38 = uVar36 << 2;
    uVar42 = uVar26 + bVar22;
    uVar46 = param_1 >> 0x1e & 0xffffffff;
    uVar37 = uVar42 - 2;
    uVar48 = uVar36 >> 0x1e & 0xffffffff | 0x40000;
    uVar45 = (uVar37 & 0xffffffff) * (uVar25 | uVar38 & 0xffffffff);
    uVar44 = uVar37 >> 0x20;
    uVar49 = param_1 << 2 & 0xffffffff;
    uVar26 = uVar43 + (uVar30 >> 0x20 | (ulonglong)CARRY8(uVar27,uVar47) << 0x20) +
                      (uVar24 >> 0x20) * uVar41 + (ulonglong)CARRY8(uVar26,(ulonglong)bVar22) + -1 +
             (ulonglong)(1 < uVar42);
    uVar42 = (uVar37 & 0xffffffff) * uVar48;
    uVar43 = (uVar37 & 0xffffffff) * uVar46;
    uVar47 = uVar25 | uVar38 & 0xffffffff;
    uVar50 = uVar26 >> 0x20;
    uVar41 = uVar44 * uVar49;
    uVar37 = uVar44 * uVar47;
    uVar49 = uVar49 * uVar50;
    uVar36 = uVar45 + uVar44 * uVar46;
    uVar27 = (uVar26 & 0xffffffff) * uVar48;
    uVar45 = (ulonglong)CARRY8(uVar45,uVar44 * uVar46);
    uVar24 = (uVar26 & 0xffffffff) * uVar46;
    uVar30 = uVar42 + uVar37;
    uVar47 = uVar47 * uVar50;
    uVar42 = (ulonglong)CARRY8(uVar42,uVar37);
    uVar37 = uVar30 + uVar49;
    if (CARRY8(uVar30,uVar49)) {
      uVar42 = uVar42 + 1;
    }
    uVar30 = uVar37 + uVar24;
    uVar25 = (uVar26 & 0xffffffff) * (uVar25 | uVar38 & 0xffffffff);
    uVar26 = (uVar26 & 0xffffffff) * (param_1 << 2 & 0xffffffff);
    if (CARRY8(uVar37,uVar24)) {
      uVar42 = uVar42 + 1;
    }
    uVar37 = uVar27 + uVar47;
    uVar24 = uVar46 * uVar50 + uVar44 * uVar48;
    uVar44 = (ulonglong)CARRY8(uVar46 * uVar50,uVar44 * uVar48);
    uVar38 = uVar24 + uVar25;
    uVar43 = uVar43 + uVar41 >> 0x20 | (ulonglong)CARRY8(uVar43,uVar41) << 0x20;
    if (CARRY8(uVar24,uVar25)) {
      uVar44 = uVar44 + 1;
    }
    uVar41 = uVar38 + uVar45 + (ulonglong)CARRY8(uVar36,uVar26);
    uVar24 = uVar30 >> 0x20 | uVar42 << 0x20;
    uVar46 = (ulonglong)CARRY8(uVar36 + uVar26,uVar43);
    uVar42 = uVar37 << 0x20;
    uVar25 = uVar41 + uVar42;
    uVar42 = uVar44 + uVar48 * uVar50 +
             (ulonglong)
             (CARRY8(uVar38,uVar45) || CARRY8(uVar38 + uVar45,(ulonglong)CARRY8(uVar36,uVar26))) +
             (uVar37 >> 0x20 | (ulonglong)CARRY8(uVar27,uVar47) << 0x20) +
             (ulonglong)CARRY8(uVar41,uVar42);
    uVar37 = uVar25 + uVar24;
    if (CARRY8(uVar25,uVar24)) {
      uVar42 = uVar42 + 1;
    }
    bVar22 = CARRY8(uVar36 + uVar26 + uVar43,uVar30 << 0x20);
    uVar36 = uVar37 + uVar46 + (ulonglong)bVar22;
    if (CARRY8(uVar37,uVar46) || CARRY8(uVar37 + uVar46,(ulonglong)bVar22)) {
      uVar42 = uVar42 + 1;
    }
    iVar33 = (int)(param_3 >> 0x20);
    iVar39 = (int)(uVar28 >> 0x20);
    uVar31 = (uint)(uVar42 >> 0x20);
    if (uVar42 >> 0x31 == 0) {
      uVar25 = (uVar36 >> 0x20) * (param_3 & 0xffffffff);
      iVar34 = iVar34 + -1;
      uVar43 = (uVar36 & 0xffffffff) * (param_3 >> 0x20);
      uVar24 = (uVar36 & 0xffffffff) * (param_3 & 0xffffffff);
      uVar37 = uVar25 + uVar43;
      uVar30 = uVar37 << 0x20;
      lVar40 = uVar24 + uVar30;
      lVar35 = (param_1 << 0x31) -
               ((uVar37 >> 0x20 | (ulonglong)CARRY8(uVar25,uVar43) << 0x20) +
                (uVar36 >> 0x20) * (param_3 >> 0x20) + (uVar36 & 0xffffffff) * (uVar29 & 0xffffffff)
                + (uVar42 & 0xffffffff) * (param_3 & 0xffffffff) + (ulonglong)CARRY8(uVar24,uVar30)
                + ((ulonglong)
                   ((int)uVar36 * iVar39 + (int)param_3 * uVar31 +
                    (int)(uVar36 >> 0x20) * (int)uVar29 + iVar33 * (int)uVar42) << 0x20) +
               (ulonglong)(lVar40 != 0));
    }
    else {
      uVar25 = uVar36 >> 1;
      uVar27 = uVar25 | uVar42 << 0x3f;
      uVar26 = (uVar25 & 0xffffffff) * (param_3 >> 0x20);
      uVar43 = uVar42 >> 1;
      uVar42 = uVar42 >> 1;
      uVar38 = (uVar27 >> 0x20) * (param_3 & 0xffffffff);
      uVar37 = uVar38 + uVar26;
      uVar24 = (uVar25 & 0xffffffff) * (param_3 & 0xffffffff);
      uVar30 = uVar37 << 0x20;
      lVar40 = uVar24 + uVar30;
      lVar35 = (param_1 << 0x30) -
               ((uVar37 >> 0x20 | (ulonglong)CARRY8(uVar38,uVar26) << 0x20) +
                (uVar27 >> 0x20) * (param_3 >> 0x20) +
                (uVar43 & 0xffffffff) * (param_3 & 0xffffffff) +
                (uVar25 & 0xffffffff) * (uVar29 & 0xffffffff) +
                ((ulonglong)
                 ((int)param_3 * (uVar31 >> 1) + (int)(uVar36 >> 1) * iVar39 + iVar33 * (int)uVar42
                 + (int)(uVar27 >> 0x20) * (int)uVar29) << 0x20) + (ulonglong)CARRY8(uVar24,uVar30)
               + (ulonglong)(lVar40 != 0));
      uVar36 = uVar27;
    }
    if (0x3fff < iVar34) goto LAB_1800196ec;
    uVar29 = -lVar40;
    if (-0x3fff < iVar34) {
      uVar30 = uVar29 >> 0x3f | lVar35 << 1;
      uVar29 = uVar42 & 0xffffffffffff | (ulonglong)(iVar34 + 0x3fffU) << 0x30;
      uVar30 = (ulonglong)
               (CARRY8(uVar30,~uVar28) ||
               CARRY8(uVar30 + ~uVar28,(ulonglong)(param_3 <= (ulonglong)(lVar40 * -2))));
      param_1 = uVar36 + uVar30;
      if (CARRY8(uVar36,uVar30)) {
        uVar29 = uVar29 + 1;
      }
      uVar23 = uVar29 | uVar23;
      goto LAB_180019880;
    }
    if (iVar34 + 0x3fffU == 0) {
      uVar42 = uVar42 & 0xffffffffffff;
      uVar29 = ~(uVar29 >> 0x3f | lVar35 << 1);
      uVar29 = (ulonglong)
               (!CARRY8(uVar28,uVar29) &&
               !CARRY8(uVar28 + uVar29,(ulonglong)((ulonglong)(lVar40 * -2) <= param_3)));
      param_1 = uVar36 + uVar29;
      if (CARRY8(uVar36,uVar29)) {
        uVar42 = uVar42 + 1;
      }
      if (uVar42 >> 0x30 == 0) {
        uVar23 = uVar42 | uVar23;
      }
      else {
        param_1 = 0;
        uVar23 = uVar23 | 0x1000000000000;
      }
      goto LAB_180019880;
    }
    uVar32 = 2 - iVar34;
    uVar31 = uVar32 & 0x7f;
    if (uVar31 < 0x71) {
      uVar29 = ~(uVar29 >> 0x3f | lVar35 << 1);
      uVar29 = (ulonglong)
               (!CARRY8(uVar28,uVar29) &&
               !CARRY8(uVar28 + uVar29,(ulonglong)((ulonglong)(lVar40 * -2) <= param_3)));
      if (CARRY8(uVar36,uVar29)) {
        uVar42 = uVar42 + 1;
      }
      bVar22 = (uVar32 & 0x40) == 0;
      param_1 = uVar42 >> ((ulonglong)uVar31 & 0x3f);
      uVar30 = 0;
      if (bVar22) {
        uVar30 = param_1;
      }
      uVar23 = uVar30 & 0xffffffffffff | uVar23;
      if (bVar22) {
        param_1 = (uVar42 << 1) << ((ulonglong)~uVar32 & 0x3f) |
                  uVar36 + uVar29 >> ((ulonglong)uVar31 & 0x3f);
      }
      goto LAB_180019880;
    }
    goto LAB_1800197e0;
  }
  uVar30 = param_2 & 0x7fffffffffffffff;
  if (0x7fff000000000000 < uVar30 || CARRY8(uVar30 + 0x8000ffffffffffff,(ulonglong)(param_1 != 0)))
  {
    uVar23 = param_2 | 0x800000000000;
    goto LAB_180019880;
  }
  uVar37 = param_4 & 0x7fffffffffffffff;
  if (0x7fff000000000000 < uVar37 || CARRY8(uVar37 + 0x8000ffffffffffff,(ulonglong)(param_3 != 0)))
  {
    uVar23 = param_4 | 0x800000000000;
    param_1 = param_3;
    goto LAB_180019880;
  }
  if (param_1 == 0 && uVar30 == 0x7fff000000000000) {
    if (param_3 == 0 && uVar37 == 0x7fff000000000000) {
LAB_1800197c8:
      param_1 = 0;
      uVar23 = 0x7fff800000000000;
      goto LAB_180019880;
    }
LAB_1800196ec:
    param_1 = 0;
    uVar23 = uVar23 | 0x7fff000000000000;
  }
  else {
    if (param_3 != 0 || uVar37 != 0x7fff000000000000) {
      if (param_1 != 0 || uVar30 != 0) {
        if (param_3 != 0 || uVar37 != 0) {
          if (uVar30 >> 0x30 == 0) {
            iVar34 = (int)LZCOUNT(uVar36);
            if (uVar36 == 0) {
              iVar34 = (int)LZCOUNT(param_1) + 0x40;
            }
            uVar42 = param_1 >> 1;
            uVar1 = iVar34 - 0xf;
            uVar30 = uVar36 << ((ulonglong)uVar1 & 0x3f);
            uVar25 = param_1 << ((ulonglong)uVar1 & 0x3f);
            iVar34 = 1 - (uVar1 & 0xff);
            uVar36 = uVar25;
            param_1 = 0;
            if ((uVar1 & 0x40) == 0) {
              uVar36 = uVar30 | uVar42 >> ((ulonglong)~uVar1 & 0x3f);
              param_1 = uVar25;
            }
          }
          else {
            iVar34 = 0;
          }
          if (uVar37 >> 0x30 == 0) {
            iVar33 = (int)LZCOUNT(uVar29);
            if (uVar29 == 0) {
              iVar33 = (int)LZCOUNT(param_3) + 0x40;
            }
            uVar37 = param_3 >> 1;
            uVar1 = iVar33 - 0xf;
            uVar30 = uVar29 << ((ulonglong)uVar1 & 0x3f);
            uVar42 = param_3 << ((ulonglong)uVar1 & 0x3f);
            uVar29 = uVar42;
            param_3 = 0;
            if ((uVar1 & 0x40) == 0) {
              uVar29 = uVar30 | uVar37 >> ((ulonglong)~uVar1 & 0x3f);
              param_3 = uVar42;
            }
            iVar34 = iVar34 + (uVar1 & 0xff) + -1;
          }
          goto LAB_18001935c;
        }
        goto LAB_1800196ec;
      }
      if (param_3 == 0 && uVar37 == 0) goto LAB_1800197c8;
    }
LAB_1800197e0:
    param_1 = 0;
  }
LAB_180019880:
  auVar51._8_8_ = uVar23;
  auVar51._0_8_ = param_1;
  return auVar51;
}

