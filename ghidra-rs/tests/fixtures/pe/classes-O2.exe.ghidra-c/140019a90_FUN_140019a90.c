
ulonglong FUN_140019a90(ulonglong *param_1)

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
  undefined4 uVar32;
  undefined4 uVar33;
  undefined4 uVar34;
  undefined4 uVar35;
  undefined8 uVar36;
  ulonglong uVar37;
  ulonglong uVar38;
  longlong lVar39;
  ulonglong uVar40;
  ulonglong uVar41;
  ulonglong uVar42;
  ulonglong uVar43;
  ulonglong uVar44;
  undefined4 extraout_XMM0_Dc;
  undefined4 extraout_XMM0_Dd;
  undefined4 local_d8;
  undefined4 uStack_d4;
  undefined4 uStack_d0;
  undefined4 uStack_cc;
  ulonglong local_c8 [2];
  undefined4 local_b8;
  undefined4 uStack_b4;
  undefined4 uStack_b0;
  undefined4 uStack_ac;
  ulonglong local_a8 [3];
  undefined4 uStack_90;
  undefined4 uStack_8c;
  ulonglong local_88;
  ulonglong uStack_80;
  undefined4 local_78;
  undefined4 uStack_74;
  undefined4 uStack_70;
  undefined4 uStack_6c;
  undefined1 local_68 [16];
  ulonglong local_58;
  undefined8 uStack_50;
  undefined8 local_48;
  ulonglong uStack_40;
  
  uVar32 = (undefined4)*param_1;
  uVar33 = *(undefined4 *)((longlong)param_1 + 4);
  uVar38 = *param_1;
  uVar44 = *param_1;
  uVar34 = (undefined4)param_1[1];
  uVar35 = *(undefined4 *)((longlong)param_1 + 0xc);
  uVar37 = param_1[1];
  uVar40 = uVar37 >> 0x30;
  local_78 = uVar32;
  uStack_74 = uVar33;
  uStack_70 = uVar34;
  uStack_6c = uVar35;
  if (0x7ffe < uVar40 || (0x7ffe < uVar40) < (uVar40 - 0x7fff < 0xffffffffffff8002)) {
    local_c8[0] = 0;
    local_c8[1] = 0;
    local_d8 = uVar32;
    uStack_d4 = uVar33;
    uStack_d0 = uVar34;
    uStack_cc = uVar35;
    uVar36 = FUN_14002c660((ulonglong *)&local_d8,local_c8);
    if (uVar37 == 0x7fff000000000000 && uVar44 == 0 || (int)uVar36 == 0) {
      return uVar38;
    }
    if (0x7fff000000000000 < uVar37 || 0x7fff000000000000 - uVar37 < (ulonglong)(uVar44 != 0)) {
      return 0;
    }
    local_a8[0] = 0;
    local_a8[1] = 0x406f000000000000;
    local_b8 = uVar32;
    uStack_b4 = uVar33;
    uStack_b0 = uVar34;
    uStack_ac = uVar35;
    uVar44 = FUN_14002a540((ulonglong *)&local_b8,local_a8);
    local_68._8_4_ = extraout_XMM0_Dc;
    local_68._0_8_ = uVar44;
    local_68._12_4_ = extraout_XMM0_Dd;
    uVar40 = ((ulonglong)local_68._8_8_ >> 0x30) - 0x70;
    uVar37 = local_68._8_8_;
  }
  uVar43 = uVar37 << 0xf | uVar44 >> 0x31 | 0x8000000000000000;
  uVar38 = uVar44 << 0xf;
  if ((uVar40 & 1) != 0) {
    uVar43 = (uVar37 & 0x1ffffffffffff) << 0xe | uVar44 >> 0x32;
    uVar38 = uVar44 << 0xe;
  }
  lVar39 = (ulonglong)*(ushort *)(&DAT_14005a5d8 + (ulonglong)((uint)(uVar37 >> 0x2a) & 0x7f) * 2) *
           0x10000;
  uVar44 = ((ulonglong)(0xc0000000 - (int)(((uVar43 >> 0x20) * lVar39 >> 0x20) * lVar39 >> 0x20)) *
            (ulonglong)*(ushort *)(&DAT_14005a5d8 + (ulonglong)((uint)(uVar37 >> 0x2a) & 0x7f) * 2)
           & 0xffffffffffff0000) << 0x11;
  auVar1._8_8_ = 0;
  auVar1._0_8_ = uVar43;
  auVar15._8_8_ = 0;
  auVar15._0_8_ = uVar44;
  uVar37 = SUB168(auVar1 * auVar15,8);
  auVar2._8_8_ = 0;
  auVar2._0_8_ = uVar37;
  auVar16._8_8_ = 0;
  auVar16._0_8_ = uVar44;
  uVar42 = 0xc000000000000000 - SUB168(auVar2 * auVar16,8);
  auVar3._8_8_ = 0;
  auVar3._0_8_ = uVar42;
  auVar17._8_8_ = 0;
  auVar17._0_8_ = uVar44;
  uVar44 = SUB168(auVar3 * auVar17,8) * 2;
  auVar4._8_8_ = 0;
  auVar4._0_8_ = uVar37;
  auVar18._8_8_ = 0;
  auVar18._0_8_ = uVar42;
  auVar5._8_8_ = 0;
  auVar5._0_8_ = SUB168(auVar4 * auVar18,8) * 2;
  auVar19._8_8_ = 0;
  auVar19._0_8_ = uVar44;
  auVar6._8_8_ = 0;
  auVar6._0_8_ = uVar44;
  auVar20._8_8_ = 0;
  auVar20._0_8_ = 0xc000000000000000 - SUB168(auVar5 * auVar19,8);
  uVar44 = SUB168(auVar6 * auVar20,8) * 2;
  auVar7._8_8_ = 0;
  auVar7._0_8_ = uVar44;
  auVar21._8_8_ = 0;
  auVar21._0_8_ = uVar43;
  auVar8._8_8_ = 0;
  auVar8._0_8_ = uVar44;
  auVar22._8_8_ = 0;
  auVar22._0_8_ = uVar38;
  auVar29._8_8_ = 0;
  auVar29._0_8_ = SUB168(auVar8 * auVar22,8);
  auVar29 = auVar7 * auVar21 + auVar29;
  uVar43 = auVar29._0_8_;
  uVar37 = auVar29._8_8_;
  auVar9._8_8_ = 0;
  auVar9._0_8_ = uVar37;
  auVar23._8_8_ = 0;
  auVar23._0_8_ = uVar44;
  auVar10._8_8_ = 0;
  auVar10._0_8_ = uVar43;
  auVar24._8_8_ = 0;
  auVar24._0_8_ = uVar44;
  auVar30._8_8_ = 0;
  auVar30._0_8_ = SUB168(auVar10 * auVar24,8);
  auVar30 = auVar9 * auVar23 + auVar30;
  lVar39 = auVar30._0_8_;
  uVar44 = (-0x4000000000000000 - auVar30._8_8_) - (ulonglong)(lVar39 != 0);
  auVar11._8_8_ = 0;
  auVar11._0_8_ = uVar44;
  auVar25._8_8_ = 0;
  auVar25._0_8_ = uVar37;
  auVar12._8_8_ = 0;
  auVar12._0_8_ = uVar44;
  auVar26._8_8_ = 0;
  auVar26._0_8_ = uVar43;
  auVar31._8_8_ = 0;
  auVar31._0_8_ = SUB168(auVar12 * auVar26,8);
  auVar13._8_8_ = 0;
  auVar13._0_8_ = -lVar39;
  auVar27._8_8_ = 0;
  auVar27._0_8_ = uVar37;
  uVar44 = SUB168(auVar13 * auVar27,8);
  auVar31 = auVar11 * auVar25 + auVar31;
  uVar37 = auVar31._0_8_;
  uVar42 = uVar37 + uVar44;
  uVar43 = auVar31._8_8_ + (ulonglong)CARRY8(uVar37,uVar44) + -1 + (ulonglong)(3 < uVar42);
  uVar42 = uVar42 - 4 >> 0xd | uVar43 << 0x33;
  uVar43 = uVar43 >> 0xd;
  auVar14._8_8_ = 0;
  auVar14._0_8_ = uVar42;
  auVar28._8_8_ = 0;
  auVar28._0_8_ = uVar42;
  uVar44 = SUB168(auVar14 * auVar28,0);
  uVar37 = uVar44 + uVar42;
  uVar38 = ((SUB168(auVar14 * auVar28,8) + uVar42 * uVar43 * 2) - (uVar38 << 0x22)) + uVar43 +
           (ulonglong)CARRY8(uVar44,uVar42);
  uVar44 = uVar37 + uVar42;
  uVar41 = uVar43 + uVar38 + (ulonglong)CARRY8(uVar37,uVar42) +
           (ulonglong)(0xfffffffffffffffe < uVar44);
  local_58 = -((longlong)uVar38 >> 0x3f) + uVar42;
  uVar37 = uVar43 + CARRY8(-((longlong)uVar38 >> 0x3f),uVar42) & 0xffffffffffff;
  uVar40 = (uVar40 << 0x2f) + 0x1fff800000000000 & 0xffff000000000000 | uVar37;
  uStack_50._0_4_ = (undefined4)uVar37;
  uStack_50._4_4_ = (undefined4)(uVar40 >> 0x20);
  if (uVar44 != 0xffffffffffffffff || uVar41 != 0) {
    uStack_80 = (uVar41 ^ uVar38) & 0x8000000000000000 | 0x1000000000000;
    local_48 = 0;
    uStack_90 = (undefined4)uStack_50;
    uStack_8c = uStack_50._4_4_;
    local_88 = 0;
    uStack_50 = uVar40;
    uStack_40 = uStack_80;
    local_a8[2] = local_58;
    local_58 = FUN_14002c3f0(local_a8 + 2,&local_88);
  }
  return local_58;
}

