
float16 * __cdecl sqrtq(float16 *__return_storage_ptr__,float16 *param_1)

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
  float16 *pfVar32;
  compiler_rt_comparef_Order cVar33;
  ulonglong uVar34;
  ulonglong uVar35;
  longlong lVar36;
  ulonglong uVar37;
  float16 *in_R8;
  float16 *pfVar38;
  ulonglong uVar39;
  ulonglong uVar40;
  ulonglong uVar41;
  undefined4 extraout_XMM0_Da;
  undefined4 extraout_XMM0_Db;
  undefined4 extraout_XMM0_Dc;
  uint extraout_XMM0_Dd;
  ulonglong local_d8;
  ulonglong uStack_d0;
  undefined8 local_c8;
  undefined8 uStack_c0;
  ulonglong local_b8;
  ulonglong uStack_b0;
  undefined8 local_a8;
  undefined8 uStack_a0;
  longlong local_98;
  ulonglong uStack_90;
  undefined8 local_88;
  ulonglong uStack_80;
  ulonglong local_78;
  ulonglong uStack_70;
  longlong local_58;
  ulonglong uStack_50;
  undefined8 local_48;
  ulonglong uStack_40;
  
  uVar41 = *(ulonglong *)__return_storage_ptr__;
  uVar34 = *(ulonglong *)((longlong)__return_storage_ptr__ + 8);
  uVar37 = uVar34 >> 0x30;
  local_78 = uVar41;
  uStack_70 = uVar34;
  if (0x7ffe < uVar37 || (0x7ffe < uVar37) < (uVar37 - 0x7fff < 0xffffffffffff8002)) {
    local_c8 = 0;
    uStack_c0 = 0;
    local_d8 = uVar41;
    uStack_d0 = uVar34;
    cVar33 = __cmptf2((float16 *)&local_d8,(float16 *)&local_c8);
    if (uVar34 == 0x7fff000000000000 && uVar41 == 0 || (int)cVar33 == 0) {
      return (float16 *)0x7fff000000000000;
    }
    if (0x7fff000000000000 < uVar34 || 0x7fff000000000000 - uVar34 < (ulonglong)(uVar41 != 0)) {
      return (float16 *)((0x7fff000000000000 - uVar34) - (ulonglong)(uVar41 != 0));
    }
    local_a8 = 0;
    uStack_a0 = 0x406f000000000000;
    local_b8 = uVar41;
    uStack_b0 = uVar34;
    __multf3((float16 *)&local_b8,(float16 *)&local_a8,in_R8);
    uVar41 = CONCAT44(extraout_XMM0_Db,extraout_XMM0_Da);
    uVar34 = CONCAT44(extraout_XMM0_Dd,extraout_XMM0_Dc);
    uVar37 = (ulonglong)(extraout_XMM0_Dd >> 0x10) - 0x70;
  }
  uVar40 = uVar34 << 0xf | uVar41 >> 0x31 | 0x8000000000000000;
  uVar35 = uVar41 << 0xf;
  if ((uVar37 & 1) != 0) {
    uVar40 = (uVar34 & 0x1ffffffffffff) << 0xe | uVar41 >> 0x32;
    uVar35 = uVar41 << 0xe;
  }
  lVar36 = (ulonglong)*(ushort *)(&DAT_14002d858 + (ulonglong)((uint)(uVar34 >> 0x2a) & 0x7f) * 2) *
           0x10000;
  uVar41 = ((ulonglong)(0xc0000000 - (int)(((uVar40 >> 0x20) * lVar36 >> 0x20) * lVar36 >> 0x20)) *
            (ulonglong)*(ushort *)(&DAT_14002d858 + (ulonglong)((uint)(uVar34 >> 0x2a) & 0x7f) * 2)
           & 0xffffffffffff0000) << 0x11;
  auVar1._8_8_ = 0;
  auVar1._0_8_ = uVar40;
  auVar15._8_8_ = 0;
  auVar15._0_8_ = uVar41;
  uVar34 = SUB168(auVar1 * auVar15,8);
  auVar2._8_8_ = 0;
  auVar2._0_8_ = uVar34;
  auVar16._8_8_ = 0;
  auVar16._0_8_ = uVar41;
  uVar39 = 0xc000000000000000 - SUB168(auVar2 * auVar16,8);
  auVar3._8_8_ = 0;
  auVar3._0_8_ = uVar39;
  auVar17._8_8_ = 0;
  auVar17._0_8_ = uVar41;
  uVar41 = SUB168(auVar3 * auVar17,8) * 2;
  auVar4._8_8_ = 0;
  auVar4._0_8_ = uVar34;
  auVar18._8_8_ = 0;
  auVar18._0_8_ = uVar39;
  auVar5._8_8_ = 0;
  auVar5._0_8_ = SUB168(auVar4 * auVar18,8) * 2;
  auVar19._8_8_ = 0;
  auVar19._0_8_ = uVar41;
  auVar6._8_8_ = 0;
  auVar6._0_8_ = uVar41;
  auVar20._8_8_ = 0;
  auVar20._0_8_ = 0xc000000000000000 - SUB168(auVar5 * auVar19,8);
  uVar41 = SUB168(auVar6 * auVar20,8) * 2;
  auVar7._8_8_ = 0;
  auVar7._0_8_ = uVar41;
  auVar21._8_8_ = 0;
  auVar21._0_8_ = uVar40;
  auVar8._8_8_ = 0;
  auVar8._0_8_ = uVar41;
  auVar22._8_8_ = 0;
  auVar22._0_8_ = uVar35;
  auVar29._8_8_ = 0;
  auVar29._0_8_ = SUB168(auVar8 * auVar22,8);
  auVar29 = auVar7 * auVar21 + auVar29;
  uVar40 = auVar29._0_8_;
  uVar34 = auVar29._8_8_;
  auVar9._8_8_ = 0;
  auVar9._0_8_ = uVar34;
  auVar23._8_8_ = 0;
  auVar23._0_8_ = uVar41;
  auVar10._8_8_ = 0;
  auVar10._0_8_ = uVar40;
  auVar24._8_8_ = 0;
  auVar24._0_8_ = uVar41;
  auVar30._8_8_ = 0;
  auVar30._0_8_ = SUB168(auVar10 * auVar24,8);
  auVar30 = auVar9 * auVar23 + auVar30;
  lVar36 = auVar30._0_8_;
  uVar41 = (-0x4000000000000000 - auVar30._8_8_) - (ulonglong)(lVar36 != 0);
  auVar11._8_8_ = 0;
  auVar11._0_8_ = uVar41;
  auVar25._8_8_ = 0;
  auVar25._0_8_ = uVar34;
  auVar12._8_8_ = 0;
  auVar12._0_8_ = uVar41;
  auVar26._8_8_ = 0;
  auVar26._0_8_ = uVar40;
  auVar31._8_8_ = 0;
  auVar31._0_8_ = SUB168(auVar12 * auVar26,8);
  auVar13._8_8_ = 0;
  auVar13._0_8_ = -lVar36;
  auVar27._8_8_ = 0;
  auVar27._0_8_ = uVar34;
  uVar41 = SUB168(auVar13 * auVar27,8);
  auVar31 = auVar11 * auVar25 + auVar31;
  uVar34 = auVar31._0_8_;
  uVar39 = uVar34 + uVar41;
  uVar40 = auVar31._8_8_ + (ulonglong)CARRY8(uVar34,uVar41) + -1 + (ulonglong)(3 < uVar39);
  uVar39 = uVar39 - 4 >> 0xd | uVar40 << 0x33;
  uVar40 = uVar40 >> 0xd;
  auVar14._8_8_ = 0;
  auVar14._0_8_ = uVar39;
  auVar28._8_8_ = 0;
  auVar28._0_8_ = uVar39;
  uVar41 = SUB168(auVar14 * auVar28,0);
  uVar34 = uVar41 + uVar39;
  uVar35 = ((SUB168(auVar14 * auVar28,8) + uVar39 * uVar40 * 2) - (uVar35 << 0x22)) + uVar40 +
           (ulonglong)CARRY8(uVar41,uVar39);
  uVar41 = uVar34 + uVar39;
  uVar34 = uVar40 + uVar35 + (ulonglong)CARRY8(uVar34,uVar39) +
           (ulonglong)(0xfffffffffffffffe < uVar41);
  local_98 = -((longlong)uVar35 >> 0x3f) + uVar39;
  pfVar38 = (float16 *)(uVar40 + CARRY8(-((longlong)uVar35 >> 0x3f),uVar39) & 0xffffffffffff);
  uStack_90 = (uVar37 << 0x2f) + 0x1fff800000000000 & 0xffff000000000000 | (ulonglong)pfVar38;
  pfVar32 = (float16 *)0x0;
  if (uVar41 != 0xffffffffffffffff || uVar34 != 0) {
    uStack_80 = (uVar34 ^ uVar35) & 0x8000000000000000 | 0x1000000000000;
    local_48 = 0;
    local_88 = 0;
    local_58 = local_98;
    uStack_50 = uStack_90;
    uStack_40 = uStack_80;
    pfVar32 = __addtf3((float16 *)&local_98,(float16 *)&local_88,pfVar38);
  }
  return pfVar32;
}

