
ulonglong FUN_14002b840(ulonglong *param_1,ulonglong *param_2)

{
  undefined1 auVar1 [16];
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
  uint uVar21;
  byte bVar22;
  int iVar23;
  ulonglong uVar24;
  ulonglong uVar25;
  ulonglong uVar26;
  ulonglong uVar27;
  longlong lVar28;
  ulonglong uVar29;
  uint uVar30;
  int iVar31;
  ulonglong uVar32;
  ulonglong uVar33;
  int iVar34;
  ulonglong uVar35;
  ulonglong uVar36;
  ulonglong uVar37;
  ulonglong uVar38;
  ulonglong uVar39;
  ulonglong uVar40;
  ulonglong uVar41;
  ulonglong uVar42;
  ulonglong uVar43;
  ulonglong uVar44;
  longlong lVar45;
  ulonglong uVar46;
  ulonglong uVar47;
  ulonglong uVar48;
  ulonglong uVar49;
  ulonglong uVar50;
  ulonglong uVar51;
  ulonglong uVar52;
  ulonglong uVar53;
  ulonglong uVar54;
  ulonglong uVar55;
  
  uVar40 = *param_1;
  uVar24 = param_1[1];
  uVar48 = *param_2;
  uVar35 = param_2[1];
  uVar30 = (ushort)(uVar24 >> 0x30) & 0x7fff;
  uVar21 = (ushort)(uVar35 >> 0x30) & 0x7fff;
  uVar46 = uVar24 & 0xffffffffffff;
  uVar49 = uVar35 & 0xffffffffffff;
  if ((uVar30 - 0x7fff < 0xffff8002) || (iVar31 = 0, uVar21 - 0x7fff < 0xffff8002)) {
    uVar24 = uVar24 & 0x7fffffffffffffff;
    if (0x7ffeffffffffffff < uVar24 && (ulonglong)(uVar40 == 0) <= uVar24 + 0x8001000000000000) {
      return uVar40;
    }
    uVar35 = uVar35 & 0x7fffffffffffffff;
    if (0x7ffeffffffffffff < uVar35 && (ulonglong)(uVar48 == 0) <= uVar35 + 0x8001000000000000) {
      return uVar48;
    }
    if (uVar24 == 0x7fff000000000000 && uVar40 == 0) {
      if (uVar48 != 0 || uVar35 != 0x7fff000000000000) {
        return 0;
      }
    }
    else {
      if (uVar35 == 0x7fff000000000000 && uVar48 == 0) {
        return 0;
      }
      if (uVar40 != 0 || uVar24 != 0) {
        if (uVar48 == 0 && uVar35 == 0) {
          return 0;
        }
        iVar31 = 0;
        if (uVar24 >> 0x30 == 0) {
          lVar28 = 0x3f;
          if (uVar46 != 0) {
            for (; uVar46 >> lVar28 == 0; lVar28 = lVar28 + -1) {
            }
          }
          lVar45 = 0x3f;
          if (uVar40 != 0) {
            for (; uVar40 >> lVar45 == 0; lVar45 = lVar45 + -1) {
            }
          }
          bVar22 = ((byte)lVar45 ^ 0x3f) + 0x40;
          if (uVar46 != 0) {
            bVar22 = (byte)lVar28 ^ 0x3f;
          }
          bVar22 = bVar22 - 0xf;
          uVar24 = uVar40 >> 0x40 - (bVar22 & 0x3f);
          uVar25 = uVar40 << (bVar22 & 0x3f);
          uVar40 = uVar25;
          uVar46 = uVar46 << (bVar22 & 0x3f) | uVar24;
          if ((bVar22 & 0x40) != 0) {
            uVar40 = 0;
            uVar46 = uVar25;
          }
          iVar31 = 1 - (uint)bVar22;
        }
        if (uVar35 >> 0x30 == 0) {
          lVar28 = 0x3f;
          if (uVar49 != 0) {
            for (; uVar49 >> lVar28 == 0; lVar28 = lVar28 + -1) {
            }
          }
          lVar45 = 0x3f;
          if (uVar48 != 0) {
            for (; uVar48 >> lVar45 == 0; lVar45 = lVar45 + -1) {
            }
          }
          bVar22 = ((byte)lVar45 ^ 0x3f) + 0x40;
          if (uVar49 != 0) {
            bVar22 = (byte)lVar28 ^ 0x3f;
          }
          bVar22 = bVar22 - 0xf;
          uVar24 = uVar48 >> 0x40 - (bVar22 & 0x3f);
          uVar35 = uVar48 << (bVar22 & 0x3f);
          uVar48 = uVar35;
          uVar49 = uVar49 << (bVar22 & 0x3f) | uVar24;
          if ((bVar22 & 0x40) != 0) {
            uVar48 = 0;
            uVar49 = uVar35;
          }
          iVar31 = iVar31 + (uint)bVar22 + -1;
        }
        goto LAB_14002b8e9;
      }
      if (uVar48 != 0 || uVar35 != 0) {
        return 0;
      }
    }
    uVar40 = 0;
  }
  else {
LAB_14002b8e9:
    uVar41 = uVar49 | 0x1000000000000;
    uVar24 = uVar41 << 0xf | uVar48 >> 0x31;
    iVar31 = (uVar30 - uVar21) + iVar31;
    auVar1._8_8_ = 0;
    auVar1._0_8_ = uVar24;
    auVar11._8_8_ = 0;
    auVar11._0_8_ = 0x7504f333f9de6484 - uVar24;
    auVar2._8_8_ = 0;
    auVar2._0_8_ = -SUB168(auVar1 * auVar11,8);
    auVar12._8_8_ = 0;
    auVar12._0_8_ = 0x7504f333f9de6484 - uVar24;
    uVar35 = SUB168(auVar2 * auVar12,0) >> 0x3f | SUB168(auVar2 * auVar12,8) << 1;
    auVar3._8_8_ = 0;
    auVar3._0_8_ = uVar35;
    auVar13._8_8_ = 0;
    auVar13._0_8_ = uVar24;
    auVar4._8_8_ = 0;
    auVar4._0_8_ = uVar35;
    auVar14._8_8_ = 0;
    auVar14._0_8_ = -SUB168(auVar3 * auVar13,8);
    uVar35 = SUB168(auVar4 * auVar14,0) >> 0x3f | SUB168(auVar4 * auVar14,8) << 1;
    auVar5._8_8_ = 0;
    auVar5._0_8_ = uVar35;
    auVar15._8_8_ = 0;
    auVar15._0_8_ = uVar24;
    auVar6._8_8_ = 0;
    auVar6._0_8_ = uVar35;
    auVar16._8_8_ = 0;
    auVar16._0_8_ = -SUB168(auVar5 * auVar15,8);
    uVar35 = SUB168(auVar6 * auVar16,0) >> 0x3f | SUB168(auVar6 * auVar16,8) << 1;
    auVar7._8_8_ = 0;
    auVar7._0_8_ = uVar35;
    auVar17._8_8_ = 0;
    auVar17._0_8_ = uVar24;
    auVar8._8_8_ = 0;
    auVar8._0_8_ = uVar35;
    auVar18._8_8_ = 0;
    auVar18._0_8_ = -SUB168(auVar7 * auVar17,8);
    uVar35 = SUB168(auVar8 * auVar18,0) >> 0x3f | SUB168(auVar8 * auVar18,8) << 1;
    auVar9._8_8_ = 0;
    auVar9._0_8_ = uVar35;
    auVar19._8_8_ = 0;
    auVar19._0_8_ = uVar24;
    auVar10._8_8_ = 0;
    auVar10._0_8_ = uVar35;
    auVar20._8_8_ = 0;
    auVar20._0_8_ = -SUB168(auVar9 * auVar19,8);
    uVar29 = (SUB168(auVar10 * auVar20,8) << 1 | SUB168(auVar10 * auVar20,0) >> 0x3f) - 1;
    uVar39 = (uVar49 & 0x1fffffffe0000 | 0x1000000000000) >> 0x11;
    uVar42 = (uVar49 & 0x1ffff) << 0xf | uVar48 >> 0x31;
    uVar35 = uVar29 & 0xffffffff;
    uVar29 = uVar29 >> 0x20;
    uVar33 = uVar29 * uVar42;
    uVar36 = uVar39 * uVar35;
    uVar42 = uVar42 * uVar35;
    uVar37 = uVar36 + uVar33;
    uVar38 = uVar37 << 0x20;
    lVar28 = (uVar48 & 0x1ffff) * 0x8000;
    uVar43 = (uVar48 & 0x1ffffffffffff) >> 0x11;
    uVar25 = uVar29 * uVar43;
    uVar24 = uVar29 * lVar28;
    uVar43 = uVar43 * uVar35;
    uVar44 = uVar43 + uVar24;
    uVar32 = (ulonglong)CARRY8(uVar43,uVar24) << 0x20 | uVar44 >> 0x20;
    uVar43 = uVar25 + uVar42;
    uVar26 = uVar43 + uVar32;
    uVar27 = uVar26 + uVar38;
    uVar24 = (ulonglong)CARRY8(uVar44 << 0x20,lVar28 * uVar35);
    lVar28 = uVar27 + uVar24;
    uVar44 = -lVar28;
    uVar39 = -(ulonglong)(lVar28 != 0) -
             ((ulonglong)CARRY8(uVar25,uVar42) + (ulonglong)CARRY8(uVar43,uVar32) +
              (ulonglong)CARRY8(uVar26,uVar38) +
              ((ulonglong)CARRY8(uVar36,uVar33) << 0x20 | uVar37 >> 0x20) + uVar29 * uVar39 +
             (ulonglong)CARRY8(uVar27,uVar24));
    uVar42 = uVar39 & 0xffffffff;
    uVar39 = uVar39 >> 0x20;
    uVar43 = uVar42 * uVar29;
    uVar36 = uVar39 * uVar35;
    uVar42 = uVar42 * uVar35;
    uVar37 = uVar36 + uVar43;
    uVar38 = uVar37 << 0x20;
    uVar33 = uVar44 & 0xffffffff;
    uVar44 = uVar44 >> 0x20;
    uVar26 = uVar44 * uVar29;
    uVar25 = uVar29 * uVar33;
    uVar44 = uVar44 * uVar35;
    uVar24 = uVar44 + uVar25;
    uVar25 = (ulonglong)CARRY8(uVar44,uVar25) << 0x20 | uVar24 >> 0x20;
    uVar27 = uVar26 + uVar42;
    uVar44 = uVar27 + uVar25;
    uVar32 = uVar44 + uVar38;
    uVar24 = (ulonglong)CARRY8(uVar24 << 0x20,uVar33 * uVar35);
    uVar35 = uVar32 + uVar24;
    uVar33 = uVar35 - 2;
    uVar38 = (ulonglong)CARRY8(uVar26,uVar42) + (ulonglong)CARRY8(uVar27,uVar25) +
             (ulonglong)CARRY8(uVar44,uVar38) +
             ((ulonglong)CARRY8(uVar36,uVar43) << 0x20 | uVar37 >> 0x20) + uVar39 * uVar29 +
             (ulonglong)CARRY8(uVar32,uVar24) + -1 + (ulonglong)(1 < uVar35);
    uVar29 = (ulonglong)((uint)(uVar46 >> 0x1e) | 0x40000);
    uVar42 = uVar38 & 0xffffffff;
    uVar35 = uVar33 & 0xffffffff;
    uVar33 = uVar33 >> 0x20;
    uVar26 = (uVar46 & 0x3fffffff) << 2 | uVar40 >> 0x3e;
    uVar32 = (uVar40 & 0x3fffffffffffffff) >> 0x1e;
    uVar25 = uVar40 * 4 & 0xffffffff;
    uVar38 = uVar38 >> 0x20;
    uVar24 = uVar33 * uVar32 + uVar26 * uVar35;
    uVar27 = (ulonglong)CARRY8(uVar33 * uVar32,uVar26 * uVar35);
    uVar39 = uVar33 * uVar26 + uVar29 * uVar35;
    uVar36 = uVar39 + uVar38 * uVar25;
    uVar37 = uVar36 + uVar42 * uVar32;
    uVar50 = uVar26 * uVar38 + uVar42 * uVar29;
    uVar43 = (ulonglong)CARRY8(uVar33 * uVar25,uVar32 * uVar35) << 0x20 |
             uVar33 * uVar25 + uVar32 * uVar35 >> 0x20;
    uVar53 = uVar32 * uVar38 + uVar33 * uVar29;
    uVar54 = uVar53 + uVar42 * uVar26;
    uVar47 = uVar24 + uVar42 * uVar25;
    uVar24 = (ulonglong)CARRY8(uVar24,uVar42 * uVar25);
    uVar46 = uVar54 + uVar27;
    uVar55 = uVar46 + uVar24;
    uVar44 = (ulonglong)CARRY8(uVar47,uVar43);
    uVar39 = (ulonglong)CARRY8(uVar33 * uVar26,uVar29 * uVar35) +
             (ulonglong)CARRY8(uVar39,uVar38 * uVar25) + (ulonglong)CARRY8(uVar36,uVar42 * uVar32)
             << 0x20 | uVar37 >> 0x20;
    uVar36 = uVar50 << 0x20;
    uVar51 = uVar36 + uVar55;
    uVar52 = uVar51 + uVar39;
    uVar35 = (ulonglong)CARRY8(uVar37 << 0x20,uVar47 + uVar43);
    uVar25 = uVar52 + uVar44;
    uVar43 = uVar25 + uVar35;
    uVar24 = ((ulonglong)CARRY8(uVar26 * uVar38,uVar42 * uVar29) << 0x20 | uVar50 >> 0x20) +
             (ulonglong)CARRY8(uVar32 * uVar38,uVar33 * uVar29) +
             (ulonglong)CARRY8(uVar53,uVar42 * uVar26) + uVar29 * uVar38 +
             (ulonglong)(CARRY8(uVar54,uVar27) || CARRY8(uVar46,uVar24)) +
             (ulonglong)CARRY8(uVar36,uVar55) + (ulonglong)CARRY8(uVar51,uVar39) +
             (ulonglong)(CARRY8(uVar52,uVar44) || CARRY8(uVar25,uVar35));
    uVar21 = (uint)(uVar24 >> 0x20);
    iVar34 = (int)(uVar48 >> 0x20);
    iVar23 = (int)(uVar41 >> 0x20);
    if (uVar24 >> 0x31 == 0) {
      uVar46 = uVar48 & 0xffffffff;
      uVar44 = (uVar43 >> 0x20) * uVar46;
      uVar35 = uVar43 & 0xffffffff;
      uVar25 = (uVar48 >> 0x20) * uVar35;
      uVar26 = uVar25 + uVar44;
      uVar27 = uVar26 << 0x20;
      lVar28 = uVar27 + uVar35 * uVar46;
      lVar45 = ((uVar40 << 0x31) -
               (((ulonglong)
                 (iVar23 * (int)uVar43 + (int)uVar49 * (int)(uVar43 >> 0x20) + iVar34 * (int)uVar24
                 + uVar21 * (int)uVar48) << 0x20) +
               (uVar49 & 0xffffffff) * uVar35 + (uVar43 >> 0x20) * (uVar48 >> 0x20) +
               (uVar24 & 0xffffffff) * uVar46 +
               ((ulonglong)CARRY8(uVar25,uVar44) << 0x20 | uVar26 >> 0x20) +
               (ulonglong)CARRY8(uVar27,uVar35 * uVar46))) - (ulonglong)(lVar28 != 0);
      iVar31 = iVar31 + -1;
    }
    else {
      uVar44 = uVar24 << 0x3f | uVar43 >> 1;
      uVar24 = uVar24 >> 1;
      uVar46 = uVar48 & 0xffffffff;
      uVar35 = uVar43 >> 1 & 0xffffffff;
      uVar29 = (uVar44 >> 0x20) * uVar46;
      uVar25 = (uVar48 >> 0x20) * uVar35;
      uVar26 = uVar25 + uVar29;
      uVar27 = uVar26 << 0x20;
      lVar28 = uVar27 + uVar35 * uVar46;
      lVar45 = ((uVar40 << 0x30) -
               (((ulonglong)
                 (iVar23 * (int)(uVar43 >> 1) + (uVar21 >> 1) * (int)uVar48 + iVar34 * (int)uVar24 +
                 (int)uVar49 * (int)(uVar44 >> 0x20)) << 0x20) +
                ((ulonglong)CARRY8(uVar25,uVar29) << 0x20 | uVar26 >> 0x20) +
                (uVar44 >> 0x20) * (uVar48 >> 0x20) + (uVar24 & 0xffffffff) * uVar46 +
                (uVar49 & 0xffffffff) * uVar35 + (ulonglong)CARRY8(uVar27,uVar35 * uVar46))) -
               (ulonglong)(lVar28 != 0);
      uVar43 = uVar44;
    }
    if (iVar31 < 0x4000) {
      uVar40 = -lVar28;
      if (iVar31 < -0x3ffe) {
        if (iVar31 == -0x3fff) {
          uVar40 = lVar45 << 1 | uVar40 >> 0x3f;
          uVar48 = (ulonglong)
                   (uVar41 < uVar40 ||
                   uVar41 - uVar40 < (ulonglong)(uVar48 < (ulonglong)(lVar28 * -2)));
          uVar40 = uVar43 + uVar48;
          if ((uVar24 & 0xffffffffffff) + (ulonglong)CARRY8(uVar43,uVar48) >> 0x30 != 0) {
            uVar40 = 0;
          }
        }
        else {
          bVar22 = (byte)(2U - iVar31);
          if ((bVar22 & 0x7f) < 0x71) {
            uVar40 = lVar45 << 1 | uVar40 >> 0x3f;
            uVar48 = (ulonglong)
                     (uVar41 < uVar40 ||
                     uVar41 - uVar40 < (ulonglong)(uVar48 < (ulonglong)(lVar28 * -2)));
            uVar24 = uVar24 + CARRY8(uVar43,uVar48);
            uVar40 = uVar24 >> (bVar22 & 0x3f);
            if ((2U - iVar31 & 0x40) == 0) {
              uVar40 = uVar43 + uVar48 >> (bVar22 & 0x3f) | uVar24 << 0x40 - (bVar22 & 0x3f);
            }
          }
          else {
            uVar40 = 0;
          }
        }
      }
      else {
        uVar40 = lVar45 << 1 | uVar40 >> 0x3f;
        uVar40 = (uVar41 <= uVar40 &&
                 (ulonglong)((ulonglong)(lVar28 * -2) < uVar48) <= uVar40 - uVar41) + uVar43;
      }
    }
    else {
      uVar40 = 0;
    }
  }
  return uVar40;
}

