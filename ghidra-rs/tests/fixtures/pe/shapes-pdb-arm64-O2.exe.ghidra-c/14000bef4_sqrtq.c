
compiler_rt_f128__struct_0_Abi__struct_1 sqrtq(compiler_rt_f128__struct_0_Abi__struct_1 *param_1)

{
  ulonglong uVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar2;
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
  compiler_rt_f128__struct_0_Abi__struct_1 cVar31;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar32;
  bool bVar33;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x1;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar34;
  ulonglong uVar35;
  longlong lVar36;
  longlong lVar37;
  ulonglong uVar38;
  longlong lVar39;
  ulonglong uVar40;
  ulonglong uVar41;
  ulonglong uVar42;
  ulonglong uVar43;
  ulonglong uVar44;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar45;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar46;
  
  cVar46.hi = (ulong64)in_x1;
  cVar46.lo = (ulong64)param_1;
  cVar32.hi = (ulong64)in_x1;
  cVar32.lo = (ulong64)param_1;
  cVar31.hi = (ulong64)in_x1;
  cVar31.lo = (ulong64)param_1;
  uVar35 = (ulonglong)in_x1 >> 0x30;
  if (!CARRY8((ulonglong)(0x7ffe < uVar35) - 1,(ulonglong)(0xffffffffffff8001 < uVar35 - 0x7fff))) {
    if (param_1 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 &&
        in_x1 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x8000000000000000) {
      return cVar31;
    }
    if (param_1 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 &&
        in_x1 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) {
      return cVar32;
    }
    if (param_1 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 &&
        in_x1 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x7fff000000000000) {
      return cVar46;
    }
    if (~(ulonglong)in_x1 < 0x8001000000000000 &&
        !CARRY8(~(ulonglong)in_x1 + 0x7fff000000000000,
                (ulonglong)(param_1 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0))) {
      return (compiler_rt_f128__struct_0_Abi__struct_1)(ZEXT816(0x7fff800000000000) << 0x40);
    }
    cVar46 = __multf3(param_1,in_x1);
    uVar35 = (cVar46.hi >> 0x30) - 0x70;
  }
  uVar38 = cVar46.hi;
  uVar43 = cVar46.lo;
  bVar33 = (uVar35 & 1) != 0;
  uVar1 = uVar43 >> 0x31 | uVar38 << 0xf | 0x8000000000000000;
  if (bVar33) {
    uVar1 = uVar43 >> 0x32 | (uVar38 & 0x1ffffffffffff) << 0xe;
  }
  lVar37 = (ulonglong)*(ushort *)(&DAT_140026808 + (uVar38 >> 0x2a & 0x7f) * 2) * 0x10000;
  uVar38 = (ulonglong)*(ushort *)(&DAT_140026808 + (uVar38 >> 0x2a & 0x7f) * 2) *
           (0xc0000000 - ((lVar37 * (uVar1 >> 0x20) >> 0x20) * lVar37 >> 0x20) & 0xffffffff) *
           0x20000 & 0xfffffffe00000000;
  auVar3._8_8_ = 0;
  auVar3._0_8_ = uVar1;
  auVar17._8_8_ = 0;
  auVar17._0_8_ = uVar38;
  uVar40 = SUB168(auVar3 * auVar17,8);
  auVar4._8_8_ = 0;
  auVar4._0_8_ = uVar40;
  auVar18._8_8_ = 0;
  auVar18._0_8_ = uVar38;
  uVar41 = 0xc000000000000000 - SUB168(auVar4 * auVar18,8);
  auVar5._8_8_ = 0;
  auVar5._0_8_ = uVar41;
  auVar19._8_8_ = 0;
  auVar19._0_8_ = uVar38;
  auVar6._8_8_ = 0;
  auVar6._0_8_ = uVar40;
  auVar20._8_8_ = 0;
  auVar20._0_8_ = uVar41;
  uVar38 = SUB168(auVar5 * auVar19,8) << 1;
  auVar7._8_8_ = 0;
  auVar7._0_8_ = SUB168(auVar6 * auVar20,8) << 1;
  auVar21._8_8_ = 0;
  auVar21._0_8_ = uVar38;
  auVar8._8_8_ = 0;
  auVar8._0_8_ = uVar38;
  auVar22._8_8_ = 0;
  auVar22._0_8_ = 0xc000000000000000 - SUB168(auVar7 * auVar21,8);
  uVar38 = uVar43 << 0xf;
  if (bVar33) {
    uVar38 = uVar43 << 0xe;
  }
  uVar41 = SUB168(auVar8 * auVar22,8) * 2;
  auVar9._8_8_ = 0;
  auVar9._0_8_ = uVar41;
  auVar23._8_8_ = 0;
  auVar23._0_8_ = uVar38;
  uVar42 = SUB168(auVar9 * auVar23,8);
  auVar10._8_8_ = 0;
  auVar10._0_8_ = uVar41;
  auVar24._8_8_ = 0;
  auVar24._0_8_ = uVar1;
  uVar40 = SUB168(auVar10 * auVar24,8);
  uVar43 = uVar42 + uVar41 * uVar1;
  auVar11._8_8_ = 0;
  auVar11._0_8_ = uVar43;
  auVar25._8_8_ = 0;
  auVar25._0_8_ = uVar41;
  uVar44 = SUB168(auVar11 * auVar25,8);
  if (CARRY8(uVar42,uVar41 * uVar1)) {
    uVar40 = uVar40 + 1;
  }
  auVar12._8_8_ = 0;
  auVar12._0_8_ = uVar40;
  auVar26._8_8_ = 0;
  auVar26._0_8_ = uVar41;
  lVar39 = SUB168(auVar12 * auVar26,8);
  lVar37 = uVar40 * uVar41 + uVar44;
  if (CARRY8(uVar40 * uVar41,uVar44)) {
    lVar39 = lVar39 + 1;
  }
  uVar41 = 0xc000000000000000 - (lVar39 + (ulonglong)(lVar37 != 0));
  auVar13._8_8_ = 0;
  auVar13._0_8_ = -lVar37;
  auVar27._8_8_ = 0;
  auVar27._0_8_ = uVar40;
  uVar42 = SUB168(auVar13 * auVar27,8);
  auVar14._8_8_ = 0;
  auVar14._0_8_ = uVar41;
  auVar28._8_8_ = 0;
  auVar28._0_8_ = uVar43;
  uVar43 = SUB168(auVar14 * auVar28,8);
  auVar15._8_8_ = 0;
  auVar15._0_8_ = uVar41;
  auVar29._8_8_ = 0;
  auVar29._0_8_ = uVar40;
  lVar37 = SUB168(auVar15 * auVar29,8);
  uVar1 = uVar41 * uVar40 + uVar43;
  if (CARRY8(uVar41 * uVar40,uVar43)) {
    lVar37 = lVar37 + 1;
  }
  uVar43 = uVar1 + uVar42;
  if (CARRY8(uVar1,uVar42)) {
    lVar37 = lVar37 + 1;
  }
  uVar40 = lVar37 + -1 + (ulonglong)(3 < uVar43);
  uVar43 = uVar43 - 4 >> 0xd | uVar40 << 0x33;
  uVar40 = uVar40 >> 0xd;
  auVar16._8_8_ = 0;
  auVar16._0_8_ = uVar43;
  auVar30._8_8_ = 0;
  auVar30._0_8_ = uVar43;
  uVar1 = uVar43 * uVar43 + uVar43;
  lVar36 = ((SUB168(auVar16 * auVar30,8) + uVar43 * uVar40 * 2) - (uVar38 << 0x22)) + uVar40 +
           (ulonglong)CARRY8(uVar43 * uVar43,uVar43);
  lVar37 = uVar43 + uVar1;
  lVar39 = uVar40 + lVar36 + (ulonglong)CARRY8(uVar43,uVar1);
  if (lVar37 == -1) {
    lVar39 = lVar39 + 1;
  }
  uVar1 = -(lVar36 >> 0x3f);
  pcVar2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)(uVar43 + uVar1);
  if (CARRY8(uVar43,uVar1)) {
    uVar40 = uVar40 + 1;
  }
  pcVar34 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
            ((uVar35 << 0x2f) + 0x1fff800000000000 & 0xffff000000000000 | uVar40 & 0xffffffffffff);
  cVar45.hi = (ulong64)pcVar34;
  cVar45.lo = (ulong64)pcVar2;
  if (lVar37 != -1 || lVar39 != 0) {
    cVar45 = __addtf3(pcVar2,pcVar34);
  }
  return cVar45;
}

