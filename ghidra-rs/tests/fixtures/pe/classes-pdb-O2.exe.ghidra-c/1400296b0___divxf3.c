
undefined1 __cdecl __divxf3(float10 *param_1,float10 *param_2,float10 *param_3)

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
  byte bVar21;
  ulonglong uVar22;
  ulonglong uVar23;
  longlong lVar24;
  ulonglong uVar25;
  ulonglong uVar26;
  byte bVar27;
  uint uVar28;
  ulonglong uVar29;
  ulonglong uVar30;
  ulonglong uVar31;
  uint uVar32;
  ulonglong uVar33;
  uint uVar34;
  ulonglong uVar35;
  ulonglong uVar36;
  ulonglong uVar37;
  ulonglong uVar38;
  ushort uVar39;
  int iVar40;
  ulonglong uVar41;
  ulonglong uVar42;
  ulonglong uVar43;
  ulonglong uVar44;
  ulonglong uVar45;
  ulonglong uVar46;
  ulonglong uVar47;
  float10 fVar48;
  ulonglong local_148;
  ushort uStack_140;
  ulonglong local_138;
  ushort uStack_130;
  
  local_148 = SUB108(*param_2,0);
  uStack_140 = (ushort)((unkuint10)*param_2 >> 0x40);
  local_138 = SUB108(*param_3,0);
  uStack_130 = (ushort)((unkuint10)*param_3 >> 0x40);
  uVar39 = (uStack_130 ^ uStack_140) & 0x8000;
  uVar31 = 0;
  if (((uStack_140 & 0x7fff) - 0x7fff < 0xffff8002) || ((uStack_130 & 0x7fff) - 0x7fff < 0xffff8002)
     ) {
    uVar31 = (ulonglong)(uStack_140 & 0x7fff);
    if (0x7fff < uVar31 || 0x7fff - uVar31 < (ulonglong)(0x8000000000000000 < local_148)) {
      fVar48 = (float10)CONCAT28(uStack_140,local_148 | 0x4000000000000000);
      goto LAB_140029b2a;
    }
    uVar29 = (ulonglong)(uStack_130 & 0x7fff);
    if (0x7fff < uVar29 || 0x7fff - uVar29 < (ulonglong)(0x8000000000000000 < local_138)) {
      fVar48 = (float10)CONCAT28(uStack_130,local_138 | 0x4000000000000000);
      goto LAB_140029b2a;
    }
    if (uVar31 == 0x7fff && local_148 == 0x8000000000000000) {
      fVar48 = (float10)NAN;
      if (uVar29 != 0x7fff || local_138 != 0x8000000000000000) {
        fVar48 = (float10)CONCAT28(uVar39 | 0x7fff,0x8000000000000000);
      }
      goto LAB_140029b2a;
    }
    if (uVar29 == 0x7fff && local_138 == 0x8000000000000000) {
      fVar48 = (float10)((unkuint10)uVar39 << 0x40);
      goto LAB_140029b2a;
    }
    if (local_148 == 0 && uVar31 == 0) {
      fVar48 = (float10)((unkuint10)uVar39 << 0x40);
      if (local_138 == 0 && uVar29 == 0) {
        fVar48 = (float10)NAN;
      }
      goto LAB_140029b2a;
    }
    if (local_138 == 0 && uVar29 == 0) {
      fVar48 = (float10)CONCAT28(uVar39 | 0x7fff,0x8000000000000000);
      goto LAB_140029b2a;
    }
    iVar40 = 0;
    if (uVar31 < (local_148 < 0x8000000000000000)) {
      lVar24 = 0x3f;
      if (local_148 != 0) {
        for (; local_148 >> lVar24 == 0; lVar24 = lVar24 + -1) {
        }
      }
      uVar34 = (uint)lVar24 ^ 0x3f;
      uVar28 = uVar34 - 0x80;
      bVar27 = (byte)uVar28;
      bVar21 = bVar27 & 0x3f;
      uVar32 = (uint)(0L << bVar21) | (uint)(local_148 >> 0x40 - bVar21);
      local_148 = local_148 << (bVar27 & 0x3f);
      if ((uVar28 & 0x40) != 0) {
        uVar32 = (uint)local_148;
        local_148 = 0;
      }
      iVar40 = 1 - uVar34;
    }
    else {
      uVar32 = 0;
    }
    if (uVar29 < (local_138 < 0x8000000000000000)) {
      lVar24 = 0x3f;
      if (local_138 != 0) {
        for (; local_138 >> lVar24 == 0; lVar24 = lVar24 + -1) {
        }
      }
      uVar28 = (uint)lVar24 ^ 0x3f;
      uVar34 = uVar28 - 0x80;
      bVar27 = (byte)uVar34;
      bVar21 = bVar27 & 0x3f;
      uVar31 = local_138 >> 0x40 - bVar21;
      uVar29 = local_138 << (bVar27 & 0x3f);
      local_138 = uVar29;
      uVar31 = 0L << bVar21 | uVar31;
      if ((uVar34 & 0x40) != 0) {
        local_138 = 0;
        uVar31 = uVar29;
      }
      iVar40 = iVar40 + uVar28 + -1;
    }
    else {
      uVar31 = 0;
    }
  }
  else {
    uVar32 = 0;
    iVar40 = 0;
  }
  uVar22 = uVar31 & 0xffff;
  uVar29 = 0x7504f333f9de6484 - local_138;
  auVar1._8_8_ = 0;
  auVar1._0_8_ = uVar29;
  auVar11._8_8_ = 0;
  auVar11._0_8_ = local_138;
  auVar2._8_8_ = 0;
  auVar2._0_8_ = -(uVar29 * uVar22 + SUB168(auVar1 * auVar11,8));
  auVar12._8_8_ = 0;
  auVar12._0_8_ = uVar29;
  uVar29 = SUB168(auVar2 * auVar12,0) >> 0x3f | SUB168(auVar2 * auVar12,8) << 1;
  iVar40 = ((uStack_140 & 0x7fff) - (uStack_130 & 0x7fff)) + iVar40;
  auVar3._8_8_ = 0;
  auVar3._0_8_ = uVar29;
  auVar13._8_8_ = 0;
  auVar13._0_8_ = local_138;
  auVar4._8_8_ = 0;
  auVar4._0_8_ = uVar29;
  auVar14._8_8_ = 0;
  auVar14._0_8_ = -(SUB168(auVar3 * auVar13,8) + uVar29 * uVar22);
  uVar29 = SUB168(auVar4 * auVar14,0) >> 0x3f | SUB168(auVar4 * auVar14,8) << 1;
  auVar5._8_8_ = 0;
  auVar5._0_8_ = uVar29;
  auVar15._8_8_ = 0;
  auVar15._0_8_ = local_138;
  auVar6._8_8_ = 0;
  auVar6._0_8_ = uVar29;
  auVar16._8_8_ = 0;
  auVar16._0_8_ = -(SUB168(auVar5 * auVar15,8) + uVar29 * uVar22);
  uVar29 = SUB168(auVar6 * auVar16,0) >> 0x3f | SUB168(auVar6 * auVar16,8) << 1;
  auVar7._8_8_ = 0;
  auVar7._0_8_ = uVar29;
  auVar17._8_8_ = 0;
  auVar17._0_8_ = local_138;
  auVar8._8_8_ = 0;
  auVar8._0_8_ = uVar29;
  auVar18._8_8_ = 0;
  auVar18._0_8_ = -(SUB168(auVar7 * auVar17,8) + uVar29 * uVar22);
  uVar29 = SUB168(auVar8 * auVar18,0) >> 0x3f | SUB168(auVar8 * auVar18,8) << 1;
  auVar9._8_8_ = 0;
  auVar9._0_8_ = uVar29;
  auVar19._8_8_ = 0;
  auVar19._0_8_ = local_138;
  auVar10._8_8_ = 0;
  auVar10._0_8_ = uVar29;
  auVar20._8_8_ = 0;
  auVar20._0_8_ = -(SUB168(auVar9 * auVar19,8) + uVar22 * uVar29);
  uVar30 = (SUB168(auVar10 * auVar20,8) << 1 | SUB168(auVar10 * auVar20,0) >> 0x3f) - 1;
  uVar26 = uVar30 & 0xffffffff;
  uVar30 = uVar30 >> 0x20;
  uVar38 = uVar30 * (local_138 & 0xffffffff);
  uVar29 = (local_138 >> 0x20) * uVar26;
  uVar35 = (local_138 & 0xffffffff) * uVar26;
  uVar22 = uVar29 + uVar38;
  uVar23 = uVar22 << 0x20;
  lVar24 = uVar23 + uVar35;
  uVar25 = -lVar24;
  uVar42 = -(ulonglong)(lVar24 != 0) -
           (((ulonglong)CARRY8(uVar29,uVar38) << 0x20 | uVar22 >> 0x20) +
            uVar30 * (local_138 >> 0x20) + (ulonglong)CARRY8(uVar23,uVar35));
  uVar33 = uVar42 & 0xffffffff;
  uVar42 = uVar42 >> 0x20;
  uVar37 = uVar33 * uVar30;
  uVar43 = uVar42 * uVar26;
  uVar33 = uVar33 * uVar26;
  uVar44 = uVar43 + uVar37;
  uVar45 = uVar44 << 0x20;
  uVar38 = uVar25 & 0xffffffff;
  uVar25 = uVar25 >> 0x20;
  uVar22 = uVar25 * uVar30;
  uVar29 = uVar30 * uVar38;
  uVar25 = uVar25 * uVar26;
  uVar41 = uVar25 + uVar29;
  uVar36 = (ulonglong)CARRY8(uVar25,uVar29) << 0x20 | uVar41 >> 0x20;
  uVar23 = uVar22 + uVar33;
  uVar25 = uVar23 + uVar36;
  uVar35 = uVar25 + uVar45;
  uVar29 = (ulonglong)CARRY8(uVar41 << 0x20,uVar38 * uVar26);
  uVar26 = uVar35 + uVar29;
  uVar38 = uVar26 - 2;
  uVar30 = (ulonglong)CARRY8(uVar22,uVar33) + (ulonglong)CARRY8(uVar23,uVar36) +
           (ulonglong)CARRY8(uVar25,uVar45) +
           ((ulonglong)CARRY8(uVar43,uVar37) << 0x20 | uVar44 >> 0x20) + uVar42 * uVar30 +
           (ulonglong)CARRY8(uVar35,uVar29) + -1 + (ulonglong)(1 < uVar26);
  uVar36 = (ulonglong)((uint)(local_148 >> 0x3e) + uVar32 * 4 & 0xffff);
  uVar43 = uVar30 & 0xffffffff;
  uVar30 = uVar30 >> 0x20;
  uVar29 = uVar38 & 0xffffffff;
  uVar38 = uVar38 >> 0x20;
  uVar22 = uVar36 * uVar29;
  uVar26 = (local_148 & 0x3fffffffffffffff) >> 0x1e;
  uVar29 = uVar26 * uVar29;
  lVar24 = (local_148 & 0x3fffffff) * 4;
  uVar23 = uVar38 * uVar26 + uVar22;
  uVar41 = (ulonglong)CARRY8(uVar38 * uVar26,uVar22);
  uVar22 = uVar30 * lVar24 + uVar38 * uVar36;
  uVar25 = uVar22 + uVar43 * uVar26;
  uVar37 = (ulonglong)CARRY8(uVar38 * lVar24,uVar29) << 0x20 | uVar38 * lVar24 + uVar29 >> 0x20;
  uVar47 = uVar30 * uVar36 << 0x20;
  uVar44 = uVar26 * uVar30 + uVar43 * uVar36;
  uVar45 = uVar44 + uVar47;
  uVar35 = uVar23 + uVar43 * lVar24;
  uVar29 = (ulonglong)CARRY8(uVar23,uVar43 * lVar24);
  uVar23 = uVar45 + uVar41;
  uVar46 = uVar23 + uVar29;
  uVar33 = (ulonglong)CARRY8(uVar35,uVar37);
  uVar38 = (ulonglong)CARRY8(uVar30 * lVar24,uVar38 * uVar36) +
           (ulonglong)CARRY8(uVar22,uVar43 * uVar26) << 0x20 | uVar25 >> 0x20;
  uVar42 = uVar38 + uVar46;
  uVar22 = (ulonglong)CARRY8(uVar25 << 0x20,uVar35 + uVar37);
  uVar25 = uVar42 + uVar33;
  uVar35 = uVar25 + uVar22;
  lVar24 = (ulonglong)CARRY8(uVar26 * uVar30,uVar43 * uVar36) + (uVar30 * uVar36 >> 0x20) +
           (ulonglong)CARRY8(uVar44,uVar47) +
           (ulonglong)(CARRY8(uVar45,uVar41) || CARRY8(uVar23,uVar29)) +
           (ulonglong)CARRY8(uVar38,uVar46) +
           (ulonglong)(CARRY8(uVar42,uVar33) || CARRY8(uVar25,uVar22));
  if (lVar24 == 0) {
    iVar40 = iVar40 + -1;
  }
  else {
    uVar35 = uVar35 >> 1 | lVar24 << 0x3f;
  }
  if (iVar40 < 0x4000) {
    if (iVar40 < -0x3ffe) {
      if (((iVar40 + 0x3fff == 0) &&
          ((uVar31 & 0xffff) >> 1 <
           (ulonglong)((local_138 >> 1 | uVar31 << 0x3f) < -(uVar35 * local_138)))) &&
         (uVar35 == 0x7fffffffffffffff)) {
        fVar48 = (float10)CONCAT28(uVar39 | 1,0x8000000000000000);
      }
      else {
        fVar48 = (float10)((unkuint10)uVar39 << 0x40);
      }
    }
    else {
      uVar31 = (ulonglong)
               ((uVar31 & 0xffff) >> 1 <
               (ulonglong)((local_138 >> 1 | uVar31 << 0x3f) < -(uVar35 * local_138)));
      fVar48 = (float10)CONCAT28(((ushort)(iVar40 + 0x3fff) | uVar39) +
                                 (ushort)CARRY8(uVar35,uVar31),uVar35 + uVar31 | 0x8000000000000000)
      ;
    }
  }
  else {
    fVar48 = (float10)CONCAT28(uVar39 | 0x7fff,0x8000000000000000);
  }
LAB_140029b2a:
  *param_1 = fVar48;
  return (char)param_1;
}

