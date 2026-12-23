
float10 * __cdecl sqrt_f80(float10 *__return_storage_ptr__,float10 *param_1)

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
  undefined1 auVar21 [16];
  undefined1 auVar22 [16];
  undefined1 auVar23 [16];
  undefined1 auVar24 [16];
  undefined1 auVar25 [16];
  undefined1 auVar26 [16];
  undefined1 auVar27 [16];
  undefined1 auVar28 [16];
  undefined1 auVar29 [16];
  undefined1 auVar30 [16];
  undefined1 auVar31 [16];
  undefined1 auVar32 [16];
  undefined1 auVar33 [16];
  undefined1 auVar34 [16];
  undefined1 auVar35 [16];
  undefined1 auVar36 [16];
  undefined1 auVar37 [16];
  ulonglong uVar38;
  ulonglong uVar39;
  uint uVar40;
  longlong lVar41;
  ulonglong uVar42;
  ulonglong uVar43;
  uint uVar44;
  ulonglong uVar45;
  ulonglong uVar46;
  ulonglong uVar47;
  ulonglong uVar48;
  float10 fVar49;
  ulonglong local_98;
  ushort uStack_90;
  ulonglong local_78;
  ushort uStack_70;
  
  fVar49 = *param_1;
  uStack_90 = (ushort)((unkuint10)fVar49 >> 0x40);
  uVar48 = (ulonglong)uStack_90;
  local_98 = SUB108(fVar49,0);
  if (0x7ffe < uVar48 || (0x7ffe < uVar48) < (uVar48 - 0x7fff < 0xffffffffffff8002)) {
    if ((uVar48 == 0x7fff && local_98 == 0x8000000000000000) ||
       ((uStack_90 & 0x7fff) == 0 && local_98 == 0)) goto LAB_14000d30b;
    if (0x7fff < uVar48 || 0x7fff - uVar48 < (ulonglong)(0x8000000000000000 < local_98)) {
      fVar49 = (fVar49 - fVar49) / (float10)0;
      goto LAB_14000d30b;
    }
    uStack_70 = (ushort)((unkuint10)(fVar49 * (float10)9.223372e+18) >> 0x40);
    local_78 = SUB108(fVar49 * (float10)9.223372e+18,0);
    uVar48 = (ulonglong)uStack_70 - 0x3f;
    local_98 = local_78;
  }
  uVar38 = local_98 >> 0x31;
  uVar42 = local_98 << 0xf;
  uVar40 = (uint)(local_98 >> 0x20);
  uVar44 = uVar40 >> 0x19 | 0x40;
  if ((uVar48 & 1) == 0) {
    uVar44 = uVar40 >> 0x19 & 0x3f;
    uVar38 = local_98 >> 0x30;
    uVar42 = local_98 << 0x10;
  }
  lVar41 = (ulonglong)*(ushort *)(&DAT_14002d858 + (ulonglong)uVar44 * 2) * 0x10000;
  uVar43 = ((ulonglong)
            (0xc0000000 -
            (int)(((uVar38 << 0x10 | uVar42 >> 0x30) * lVar41 >> 0x20) * lVar41 >> 0x20)) *
            (ulonglong)*(ushort *)(&DAT_14002d858 + (ulonglong)uVar44 * 2) & 0xffffffffffff0000) <<
           0x11;
  uVar46 = uVar38 << 0x30 | uVar42 >> 0x10;
  auVar1._8_8_ = 0;
  auVar1._0_8_ = uVar43;
  auVar17._8_8_ = 0;
  auVar17._0_8_ = uVar46;
  uVar39 = SUB168(auVar1 * auVar17,8);
  auVar2._8_8_ = 0;
  auVar2._0_8_ = uVar39;
  auVar18._8_8_ = 0;
  auVar18._0_8_ = uVar43;
  uVar45 = 0xc000000000000000 - SUB168(auVar2 * auVar18,8);
  auVar3._8_8_ = 0;
  auVar3._0_8_ = uVar45;
  auVar19._8_8_ = 0;
  auVar19._0_8_ = uVar43;
  uVar43 = SUB168(auVar3 * auVar19,8) * 2;
  auVar4._8_8_ = 0;
  auVar4._0_8_ = uVar39;
  auVar20._8_8_ = 0;
  auVar20._0_8_ = uVar45;
  auVar5._8_8_ = 0;
  auVar5._0_8_ = SUB168(auVar4 * auVar20,8) * 2;
  auVar21._8_8_ = 0;
  auVar21._0_8_ = uVar43;
  auVar6._8_8_ = 0;
  auVar6._0_8_ = uVar43;
  auVar22._8_8_ = 0;
  auVar22._0_8_ = 0xc000000000000000 - SUB168(auVar5 * auVar21,8);
  uVar38 = uVar38 << 0x18 | uVar42 >> 0x28;
  uVar43 = SUB168(auVar6 * auVar22,8) >> 0x17 & 0xffffffffff;
  uVar40 = SUB164(auVar6 * auVar22,8) & 0x7fffff;
  auVar7._8_8_ = 0;
  auVar7._0_8_ = uVar43;
  auVar23._8_8_ = 0;
  auVar23._0_8_ = uVar38;
  auVar24._8_8_ = 0;
  auVar24._0_8_ = uVar38;
  auVar24 = ZEXT416(uVar40) * (undefined1  [16])0x20000 * auVar24;
  uVar38 = auVar24._8_8_ << 0x18 | auVar24._0_8_ >> 0x28;
  auVar8._8_8_ = 0;
  auVar8._0_8_ = uVar43;
  auVar25._8_8_ = 0;
  auVar25._0_8_ = uVar42 & 0xffffff8000;
  auVar33._8_8_ = 0;
  auVar33._0_8_ = SUB168(auVar8 * auVar25,8) << 0x18 | SUB168(auVar8 * auVar25,0) >> 0x28;
  auVar33 = auVar7 * auVar23 + auVar33;
  uVar39 = auVar33._0_8_;
  uVar45 = uVar39 + uVar38;
  uVar39 = (ulonglong)(ushort)(auVar33._8_2_ + (ushort)CARRY8(uVar39,uVar38)) << 0x18 |
           uVar45 >> 0x28;
  auVar9._8_8_ = 0;
  auVar9._0_8_ = uVar39;
  auVar26._8_8_ = 0;
  auVar26._0_8_ = uVar43;
  auVar10._8_8_ = 0;
  auVar10._0_8_ = uVar39;
  auVar10 = auVar10 * ZEXT416(uVar40) * (undefined1  [16])0x20000;
  auVar34._8_8_ = 0;
  auVar34._0_8_ = auVar10._0_8_ >> 0x28 | auVar10._8_8_ << 0x18;
  uVar45 = uVar45 & 0xffffffffff;
  auVar11._8_8_ = 0;
  auVar11._0_8_ = uVar45;
  auVar27._8_8_ = 0;
  auVar27._0_8_ = uVar43;
  uVar38 = SUB168(auVar11 * auVar27,0) >> 0x28 | SUB168(auVar11 * auVar27,8) << 0x18;
  auVar34 = auVar9 * auVar26 + auVar34;
  uVar47 = auVar34._0_8_;
  lVar41 = uVar38 + uVar47;
  uVar43 = -lVar41;
  uVar38 = (ulonglong)
           (ushort)((-0x4000 - (auVar34._8_2_ + (ushort)CARRY8(uVar38,uVar47))) -
                   (ushort)(lVar41 != 0)) << 0x18 | uVar43 >> 0x28;
  auVar12._8_8_ = 0;
  auVar12._0_8_ = uVar38;
  auVar28._8_8_ = 0;
  auVar28._0_8_ = uVar39;
  auVar13._8_8_ = 0;
  auVar13._0_8_ = uVar38;
  auVar29._8_8_ = 0;
  auVar29._0_8_ = uVar45;
  auVar35._8_8_ = 0;
  auVar35._0_8_ = SUB168(auVar13 * auVar29,8) << 0x18 | SUB168(auVar13 * auVar29,0) >> 0x28;
  auVar14._8_8_ = 0;
  auVar14._0_8_ = uVar43 & 0xffffffffff;
  auVar30._8_8_ = 0;
  auVar30._0_8_ = uVar39;
  uVar38 = SUB168(auVar14 * auVar30,8) << 0x18 | SUB168(auVar14 * auVar30,0) >> 0x28;
  auVar35 = auVar12 * auVar28 + auVar35;
  uVar43 = auVar35._0_8_;
  uVar39 = uVar43 + uVar38;
  uVar45 = uVar39 - 4;
  lVar41 = auVar35._8_8_ + (ulonglong)CARRY8(uVar43,uVar38) + -1 + (ulonglong)(3 < uVar39);
  uVar40 = (uint)lVar41 & 0xffff;
  uVar38 = uVar45 >> 0xe;
  uVar39 = lVar41 << 0x32 | uVar38;
  uVar45 = uVar45 >> 0x36 | (ulonglong)(uVar40 << 10);
  uVar38 = uVar38 & 0xffffffffff;
  auVar15._8_8_ = 0;
  auVar15._0_8_ = uVar38;
  auVar31._8_8_ = 0;
  auVar31._0_8_ = uVar38;
  auVar16._8_8_ = 0;
  auVar16._0_8_ = uVar39;
  auVar32._8_8_ = 0;
  auVar32._0_8_ = uVar45;
  uVar38 = SUB168(auVar16 * auVar32,0);
  uVar40 = uVar40 >> 0xe;
  auVar37._8_4_ = uVar40;
  auVar37._0_8_ = uVar39;
  auVar37._12_4_ = 0;
  uVar43 = uVar38 << 0x29;
  uVar47 = uVar39 - (uVar42 << 0x30);
  auVar36._8_8_ =
       ((uVar40 - uVar46) - (ulonglong)(uVar39 < uVar42 << 0x30)) +
       ((ulonglong)(SUB164(auVar16 * auVar32,8) + (int)uVar45 * uVar40) << 0x29 | uVar38 >> 0x17) +
       (ulonglong)CARRY8(uVar47,uVar43);
  auVar36._0_8_ = uVar47 + uVar43;
  auVar36 = auVar15 * auVar31 + auVar36;
  uVar42 = SUB168(auVar36 + auVar37,0);
  uVar38 = SUB168(auVar36 + auVar37,8) + (ulonglong)(0xfffffffffffffffe < uVar42);
  fVar49 = (float10)CONCAT28((short)(uVar48 >> 1) + 0x1fff +
                             (ushort)(0x7fffffffffffffff < uVar48 << 0x3f),
                             ((auVar36._8_8_ & 0xffff) >> 0xf) + uVar39 | 0x8000000000000000);
  if ((uVar38 & 0xffff) != 0 || uVar42 != 0xffffffffffffffff) {
    fVar49 = (float10)CONCAT28(((ushort)uVar38 ^ auVar36._8_2_) & 0x8000 | 1,0x8000000000000000) +
             fVar49;
  }
LAB_14000d30b:
  *__return_storage_ptr__ = fVar49;
  return __return_storage_ptr__;
}

