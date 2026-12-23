
float16 * __cdecl __divtf3(float16 *__return_storage_ptr__,float16 *param_1,float16 *param_2)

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
  ulonglong uVar21;
  ulonglong uVar22;
  uint uVar23;
  float16 *pfVar24;
  byte bVar25;
  int iVar26;
  ulonglong uVar27;
  ulonglong uVar28;
  ulonglong uVar29;
  ulonglong uVar30;
  longlong lVar31;
  ulonglong uVar32;
  uint uVar33;
  int iVar34;
  ulonglong uVar35;
  ulonglong uVar36;
  int iVar37;
  ulonglong uVar38;
  ulonglong uVar39;
  ulonglong uVar40;
  ulonglong uVar41;
  ulonglong uVar42;
  ulonglong uVar43;
  ulonglong uVar44;
  ulonglong uVar45;
  ulonglong uVar46;
  longlong lVar47;
  ulonglong uVar48;
  ulonglong uVar49;
  ulonglong uVar50;
  ulonglong uVar51;
  ulonglong uVar52;
  ulonglong uVar53;
  ulonglong uVar54;
  ulonglong uVar55;
  ulonglong uVar56;
  ulonglong uVar57;
  ulonglong uVar58;
  
  uVar48 = *(ulonglong *)__return_storage_ptr__;
  uVar21 = *(ulonglong *)((longlong)__return_storage_ptr__ + 8);
  uVar51 = *(ulonglong *)param_1;
  uVar22 = *(ulonglong *)((longlong)param_1 + 8);
  uVar33 = (ushort)(uVar21 >> 0x30) & 0x7fff;
  uVar23 = (ushort)(uVar22 >> 0x30) & 0x7fff;
  pfVar24 = (float16 *)(ulonglong)uVar23;
  uVar49 = uVar21 & 0xffffffffffff;
  uVar52 = uVar22 & 0xffffffffffff;
  if ((uVar33 - 0x7fff < 0xffff8002) || (iVar34 = 0, uVar23 - 0x7fff < 0xffff8002)) {
    uVar27 = uVar21 & 0x7fffffffffffffff;
    if (0x7ffeffffffffffff < uVar27 && (ulonglong)(uVar48 == 0) <= uVar27 + 0x8001000000000000) {
      return (float16 *)0x800000000000;
    }
    uVar38 = uVar22 & 0x7fffffffffffffff;
    if (0x7ffeffffffffffff < uVar38 && (ulonglong)(uVar51 == 0) <= uVar38 + 0x8001000000000000) {
      return (float16 *)0x800000000000;
    }
    if (uVar27 == 0x7fff000000000000 && uVar48 == 0) {
      return pfVar24;
    }
    if (uVar38 == 0x7fff000000000000 && uVar51 == 0) {
      return pfVar24;
    }
    if (uVar48 == 0 && uVar27 == 0) {
      return pfVar24;
    }
    if (uVar51 == 0 && uVar38 == 0) {
      return pfVar24;
    }
    iVar34 = 0;
    if (uVar27 >> 0x30 == 0) {
      lVar31 = 0x3f;
      if (uVar49 != 0) {
        for (; uVar49 >> lVar31 == 0; lVar31 = lVar31 + -1) {
        }
      }
      lVar47 = 0x3f;
      if (uVar48 != 0) {
        for (; uVar48 >> lVar47 == 0; lVar47 = lVar47 + -1) {
        }
      }
      bVar25 = ((byte)lVar47 ^ 0x3f) + 0x40;
      if (uVar49 != 0) {
        bVar25 = (byte)lVar31 ^ 0x3f;
      }
      bVar25 = bVar25 - 0xf;
      uVar27 = uVar48 >> 0x40 - (bVar25 & 0x3f);
      uVar28 = uVar48 << (bVar25 & 0x3f);
      uVar48 = uVar28;
      uVar49 = uVar49 << (bVar25 & 0x3f) | uVar27;
      if ((bVar25 & 0x40) != 0) {
        uVar48 = 0;
        uVar49 = uVar28;
      }
      iVar34 = 1 - (uint)bVar25;
    }
    if (uVar38 >> 0x30 == 0) {
      lVar31 = 0x3f;
      if (uVar52 != 0) {
        for (; uVar52 >> lVar31 == 0; lVar31 = lVar31 + -1) {
        }
      }
      lVar47 = 0x3f;
      if (uVar51 != 0) {
        for (; uVar51 >> lVar47 == 0; lVar47 = lVar47 + -1) {
        }
      }
      bVar25 = ((byte)lVar47 ^ 0x3f) + 0x40;
      if (uVar52 != 0) {
        bVar25 = (byte)lVar31 ^ 0x3f;
      }
      bVar25 = bVar25 - 0xf;
      uVar27 = uVar51 >> 0x40 - (bVar25 & 0x3f);
      uVar38 = uVar51 << (bVar25 & 0x3f);
      uVar51 = uVar38;
      uVar52 = uVar52 << (bVar25 & 0x3f) | uVar27;
      if ((bVar25 & 0x40) != 0) {
        uVar51 = 0;
        uVar52 = uVar38;
      }
      iVar34 = iVar34 + (uint)bVar25 + -1;
    }
  }
  uVar43 = uVar52 | 0x1000000000000;
  uVar27 = uVar43 << 0xf | uVar51 >> 0x31;
  iVar34 = (uVar33 - uVar23) + iVar34;
  auVar1._8_8_ = 0;
  auVar1._0_8_ = uVar27;
  auVar11._8_8_ = 0;
  auVar11._0_8_ = 0x7504f333f9de6484 - uVar27;
  auVar2._8_8_ = 0;
  auVar2._0_8_ = -SUB168(auVar1 * auVar11,8);
  auVar12._8_8_ = 0;
  auVar12._0_8_ = 0x7504f333f9de6484 - uVar27;
  uVar38 = SUB168(auVar2 * auVar12,0) >> 0x3f | SUB168(auVar2 * auVar12,8) << 1;
  auVar3._8_8_ = 0;
  auVar3._0_8_ = uVar38;
  auVar13._8_8_ = 0;
  auVar13._0_8_ = uVar27;
  auVar4._8_8_ = 0;
  auVar4._0_8_ = uVar38;
  auVar14._8_8_ = 0;
  auVar14._0_8_ = -SUB168(auVar3 * auVar13,8);
  uVar38 = SUB168(auVar4 * auVar14,0) >> 0x3f | SUB168(auVar4 * auVar14,8) << 1;
  auVar5._8_8_ = 0;
  auVar5._0_8_ = uVar38;
  auVar15._8_8_ = 0;
  auVar15._0_8_ = uVar27;
  auVar6._8_8_ = 0;
  auVar6._0_8_ = uVar38;
  auVar16._8_8_ = 0;
  auVar16._0_8_ = -SUB168(auVar5 * auVar15,8);
  uVar38 = SUB168(auVar6 * auVar16,0) >> 0x3f | SUB168(auVar6 * auVar16,8) << 1;
  auVar7._8_8_ = 0;
  auVar7._0_8_ = uVar38;
  auVar17._8_8_ = 0;
  auVar17._0_8_ = uVar27;
  auVar8._8_8_ = 0;
  auVar8._0_8_ = uVar38;
  auVar18._8_8_ = 0;
  auVar18._0_8_ = -SUB168(auVar7 * auVar17,8);
  uVar38 = SUB168(auVar8 * auVar18,0) >> 0x3f | SUB168(auVar8 * auVar18,8) << 1;
  auVar9._8_8_ = 0;
  auVar9._0_8_ = uVar38;
  auVar19._8_8_ = 0;
  auVar19._0_8_ = uVar27;
  auVar10._8_8_ = 0;
  auVar10._0_8_ = uVar38;
  auVar20._8_8_ = 0;
  auVar20._0_8_ = -SUB168(auVar9 * auVar19,8);
  uVar32 = (SUB168(auVar10 * auVar20,8) << 1 | SUB168(auVar10 * auVar20,0) >> 0x3f) - 1;
  uVar42 = (uVar52 & 0x1fffffffe0000 | 0x1000000000000) >> 0x11;
  uVar44 = (uVar52 & 0x1ffff) << 0xf | uVar51 >> 0x31;
  uVar38 = uVar32 & 0xffffffff;
  uVar32 = uVar32 >> 0x20;
  uVar36 = uVar32 * uVar44;
  uVar39 = uVar42 * uVar38;
  uVar44 = uVar44 * uVar38;
  uVar40 = uVar39 + uVar36;
  uVar41 = uVar40 << 0x20;
  lVar31 = (uVar51 & 0x1ffff) * 0x8000;
  uVar45 = (uVar51 & 0x1ffffffffffff) >> 0x11;
  uVar28 = uVar32 * uVar45;
  uVar27 = uVar32 * lVar31;
  uVar45 = uVar45 * uVar38;
  uVar46 = uVar45 + uVar27;
  uVar35 = (ulonglong)CARRY8(uVar45,uVar27) << 0x20 | uVar46 >> 0x20;
  uVar45 = uVar28 + uVar44;
  uVar29 = uVar45 + uVar35;
  uVar30 = uVar29 + uVar41;
  uVar27 = (ulonglong)CARRY8(uVar46 << 0x20,lVar31 * uVar38);
  lVar31 = uVar30 + uVar27;
  uVar46 = -lVar31;
  uVar42 = -(ulonglong)(lVar31 != 0) -
           ((ulonglong)CARRY8(uVar28,uVar44) + (ulonglong)CARRY8(uVar45,uVar35) +
            (ulonglong)CARRY8(uVar29,uVar41) +
            ((ulonglong)CARRY8(uVar39,uVar36) << 0x20 | uVar40 >> 0x20) + uVar32 * uVar42 +
           (ulonglong)CARRY8(uVar30,uVar27));
  uVar44 = uVar42 & 0xffffffff;
  uVar42 = uVar42 >> 0x20;
  uVar45 = uVar44 * uVar32;
  uVar39 = uVar42 * uVar38;
  uVar44 = uVar44 * uVar38;
  uVar40 = uVar39 + uVar45;
  uVar41 = uVar40 << 0x20;
  uVar36 = uVar46 & 0xffffffff;
  uVar46 = uVar46 >> 0x20;
  uVar29 = uVar46 * uVar32;
  uVar28 = uVar32 * uVar36;
  uVar46 = uVar46 * uVar38;
  uVar27 = uVar46 + uVar28;
  uVar28 = (ulonglong)CARRY8(uVar46,uVar28) << 0x20 | uVar27 >> 0x20;
  uVar30 = uVar29 + uVar44;
  uVar46 = uVar30 + uVar28;
  uVar35 = uVar46 + uVar41;
  uVar27 = (ulonglong)CARRY8(uVar27 << 0x20,uVar36 * uVar38);
  uVar38 = uVar35 + uVar27;
  uVar36 = uVar38 - 2;
  uVar41 = (ulonglong)CARRY8(uVar29,uVar44) + (ulonglong)CARRY8(uVar30,uVar28) +
           (ulonglong)CARRY8(uVar46,uVar41) +
           ((ulonglong)CARRY8(uVar39,uVar45) << 0x20 | uVar40 >> 0x20) + uVar42 * uVar32 +
           (ulonglong)CARRY8(uVar35,uVar27) + -1 + (ulonglong)(1 < uVar38);
  uVar32 = (ulonglong)((uint)(uVar49 >> 0x1e) | 0x40000);
  uVar44 = uVar41 & 0xffffffff;
  uVar27 = uVar36 & 0xffffffff;
  uVar36 = uVar36 >> 0x20;
  uVar29 = (uVar49 & 0x3fffffff) << 2 | uVar48 >> 0x3e;
  uVar35 = (uVar48 & 0x3fffffffffffffff) >> 0x1e;
  uVar28 = uVar48 * 4 & 0xffffffff;
  uVar41 = uVar41 >> 0x20;
  uVar49 = uVar36 * uVar35 + uVar29 * uVar27;
  uVar30 = (ulonglong)CARRY8(uVar36 * uVar35,uVar29 * uVar27);
  uVar42 = uVar36 * uVar29 + uVar32 * uVar27;
  uVar39 = uVar42 + uVar41 * uVar28;
  uVar40 = uVar39 + uVar44 * uVar35;
  uVar53 = uVar29 * uVar41 + uVar44 * uVar32;
  uVar45 = (ulonglong)CARRY8(uVar36 * uVar28,uVar35 * uVar27) << 0x20 |
           uVar36 * uVar28 + uVar35 * uVar27 >> 0x20;
  uVar56 = uVar35 * uVar41 + uVar36 * uVar32;
  uVar57 = uVar56 + uVar44 * uVar29;
  uVar50 = uVar49 + uVar44 * uVar28;
  uVar49 = (ulonglong)CARRY8(uVar49,uVar44 * uVar28);
  uVar38 = uVar57 + uVar30;
  uVar58 = uVar38 + uVar49;
  uVar46 = (ulonglong)CARRY8(uVar50,uVar45);
  uVar42 = (ulonglong)CARRY8(uVar36 * uVar29,uVar32 * uVar27) +
           (ulonglong)CARRY8(uVar42,uVar41 * uVar28) + (ulonglong)CARRY8(uVar39,uVar44 * uVar35) <<
           0x20 | uVar40 >> 0x20;
  uVar39 = uVar53 << 0x20;
  uVar54 = uVar39 + uVar58;
  uVar55 = uVar54 + uVar42;
  uVar27 = (ulonglong)CARRY8(uVar40 << 0x20,uVar50 + uVar45);
  uVar28 = uVar55 + uVar46;
  uVar45 = uVar28 + uVar27;
  uVar49 = ((ulonglong)CARRY8(uVar29 * uVar41,uVar44 * uVar32) << 0x20 | uVar53 >> 0x20) +
           (ulonglong)CARRY8(uVar35 * uVar41,uVar36 * uVar32) +
           (ulonglong)CARRY8(uVar56,uVar44 * uVar29) + uVar32 * uVar41 +
           (ulonglong)(CARRY8(uVar57,uVar30) || CARRY8(uVar38,uVar49)) +
           (ulonglong)CARRY8(uVar39,uVar58) + (ulonglong)CARRY8(uVar54,uVar42) +
           (ulonglong)(CARRY8(uVar55,uVar46) || CARRY8(uVar28,uVar27));
  uVar23 = (uint)(uVar49 >> 0x20);
  iVar37 = (int)(uVar51 >> 0x20);
  iVar26 = (int)(uVar43 >> 0x20);
  if (uVar49 >> 0x31 == 0) {
    uVar38 = uVar51 & 0xffffffff;
    uVar46 = (uVar45 >> 0x20) * uVar38;
    uVar27 = uVar45 & 0xffffffff;
    uVar28 = (uVar51 >> 0x20) * uVar27;
    uVar29 = uVar28 + uVar46;
    uVar30 = uVar29 << 0x20;
    lVar31 = uVar30 + uVar27 * uVar38;
    lVar47 = ((uVar48 << 0x31) -
             (((ulonglong)
               (iVar26 * (int)uVar45 + (int)uVar52 * (int)(uVar45 >> 0x20) + iVar37 * (int)uVar49 +
               uVar23 * (int)uVar51) << 0x20) +
             (uVar52 & 0xffffffff) * uVar27 + (uVar45 >> 0x20) * (uVar51 >> 0x20) +
             (uVar49 & 0xffffffff) * uVar38 +
             ((ulonglong)CARRY8(uVar28,uVar46) << 0x20 | uVar29 >> 0x20) +
             (ulonglong)CARRY8(uVar30,uVar27 * uVar38))) - (ulonglong)(lVar31 != 0);
    iVar34 = iVar34 + -1;
  }
  else {
    uVar46 = uVar49 << 0x3f | uVar45 >> 1;
    uVar49 = uVar49 >> 1;
    uVar38 = uVar51 & 0xffffffff;
    uVar27 = uVar45 >> 1 & 0xffffffff;
    uVar32 = (uVar46 >> 0x20) * uVar38;
    uVar28 = (uVar51 >> 0x20) * uVar27;
    uVar29 = uVar28 + uVar32;
    uVar30 = uVar29 << 0x20;
    lVar31 = uVar30 + uVar27 * uVar38;
    lVar47 = ((uVar48 << 0x30) -
             (((ulonglong)
               (iVar26 * (int)(uVar45 >> 1) + (uVar23 >> 1) * (int)uVar51 + iVar37 * (int)uVar49 +
               (int)uVar52 * (int)(uVar46 >> 0x20)) << 0x20) +
              ((ulonglong)CARRY8(uVar28,uVar32) << 0x20 | uVar29 >> 0x20) +
              (uVar46 >> 0x20) * (uVar51 >> 0x20) + (uVar49 & 0xffffffff) * uVar38 +
              (uVar52 & 0xffffffff) * uVar27 + (ulonglong)CARRY8(uVar30,uVar27 * uVar38))) -
             (ulonglong)(lVar31 != 0);
    uVar45 = uVar46;
  }
  if (iVar34 < 0x4000) {
    if (iVar34 < -0x3ffe) {
      if (iVar34 + 0x3fffU == 0) {
        uVar48 = lVar47 << 1 | (ulonglong)-lVar31 >> 0x3f;
        if ((uVar49 & 0xffffffffffff) +
            (ulonglong)
            CARRY8(uVar45,(ulonglong)
                          (uVar43 < uVar48 ||
                          uVar43 - uVar48 < (ulonglong)(uVar51 < (ulonglong)(lVar31 * -2)))) >> 0x30
            == 0) {
          pfVar24 = (float16 *)0x0;
        }
        else {
          pfVar24 = (float16 *)0x1000000000000;
        }
      }
      else {
        uVar23 = 2 - iVar34;
        pfVar24 = (float16 *)((ulonglong)uVar23 & 0xffffffffffffff7f);
        if ((byte)pfVar24 < 0x71) {
          uVar48 = lVar47 << 1 | (ulonglong)-lVar31 >> 0x3f;
          uVar48 = uVar49 + CARRY8(uVar45,(ulonglong)
                                          (uVar43 < uVar48 ||
                                          uVar43 - uVar48 <
                                          (ulonglong)(uVar51 < (ulonglong)(lVar31 * -2)))) >>
                   ((byte)uVar23 & 0x3f);
          if ((uVar23 & 0x40) != 0) {
            uVar48 = 0;
          }
          pfVar24 = (float16 *)(uVar48 & 0xffffffffffff | (uVar22 ^ uVar21) & 0x8000000000000000);
        }
      }
    }
    else {
      pfVar24 = (float16 *)((ulonglong)(iVar34 + 0x3fffU) << 0x30);
    }
  }
  else {
    pfVar24 = (float16 *)0x7fff000000000000;
  }
  return pfVar24;
}

