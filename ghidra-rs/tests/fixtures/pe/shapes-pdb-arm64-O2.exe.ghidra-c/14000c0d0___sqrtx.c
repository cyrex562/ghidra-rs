
compiler_rt_f80__struct_2_Abi __sqrtx(compiler_rt_f80__struct_2_Abi *param_1)

{
  ulonglong uVar1;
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
  bool bVar34;
  ushort in_w1;
  compiler_rt_f80__struct_2_Abi *pcVar35;
  uint uVar36;
  ulonglong uVar37;
  ulonglong uVar38;
  longlong lVar39;
  ulonglong uVar40;
  ulonglong uVar41;
  ulonglong uVar42;
  longlong lVar43;
  ulonglong uVar44;
  ulonglong uVar45;
  ulonglong uVar46;
  ulonglong uVar47;
  compiler_rt_f80__struct_2_Abi cVar48;
  compiler_rt_f80__struct_2_Abi *local_40;
  undefined2 local_38;
  undefined8 local_30;
  ushort local_28;
  compiler_rt_f80__struct_2_Abi *local_20;
  ushort local_18;
  
  uVar36 = (uint)in_w1;
  pcVar35 = (compiler_rt_f80__struct_2_Abi *)(ulonglong)in_w1;
  if (uVar36 - 0x7fff < 0xffff8002) {
    local_40 = param_1;
    if (((param_1 == (compiler_rt_f80__struct_2_Abi *)0x0 &&
          pcVar35 == (compiler_rt_f80__struct_2_Abi *)0x8000) ||
        (param_1 == (compiler_rt_f80__struct_2_Abi *)0x0 && in_w1 == 0)) ||
       (in_w1 == 0x7fff && param_1 == (compiler_rt_f80__struct_2_Abi *)0x8000000000000000))
    goto LAB_14000c318;
    if (0x7fff < (ulonglong)in_w1 ||
        CARRY8((ulonglong)in_w1 - 0x8000,
               (ulonglong)((compiler_rt_f80__struct_2_Abi *)0x8000000000000000 < param_1))) {
      cVar48 = __subxf3(param_1,pcVar35);
      cVar48 = __divxf3((compiler_rt_f80__struct_2_Abi *)cVar48.mantissa,cVar48._8_8_);
      local_40 = (compiler_rt_f80__struct_2_Abi *)cVar48.mantissa;
      uVar36 = cVar48._8_4_ & 0xffff;
      goto LAB_14000c318;
    }
    cVar48 = __mulxf3(param_1,pcVar35);
    param_1 = (compiler_rt_f80__struct_2_Abi *)cVar48.mantissa;
    pcVar35 = (compiler_rt_f80__struct_2_Abi *)((cVar48._8_8_ & 0xffff) - 0x3f);
  }
  bVar34 = ((ulonglong)pcVar35 & 1) != 0;
  uVar38 = (ulonglong)param_1 >> 0x30;
  uVar41 = (ulonglong)param_1 >> 0x39 & 0x3f;
  if (bVar34) {
    uVar38 = (ulonglong)param_1 >> 0x31;
    uVar41 = (ulonglong)param_1 >> 0x39 | 0x40;
  }
  uVar1 = (longlong)param_1 << 0x10;
  if (bVar34) {
    uVar1 = (longlong)param_1 << 0xf;
  }
  uVar37 = uVar1 >> 0x10 | uVar38 << 0x30;
  lVar43 = (ulonglong)*(ushort *)(&DAT_140026808 + uVar41 * 2) * 0x10000;
  uVar40 = uVar1 >> 0x28 | uVar38 << 0x18;
  uVar38 = (ulonglong)*(ushort *)(&DAT_140026808 + uVar41 * 2) *
           (0xc0000000 - ((lVar43 * (uVar1 >> 0x30 | uVar38 << 0x10) >> 0x20) * lVar43 >> 0x20) &
           0xffffffff) * 0x20000 & 0xfffffffe00000000;
  auVar2._8_8_ = 0;
  auVar2._0_8_ = uVar38;
  auVar18._8_8_ = 0;
  auVar18._0_8_ = uVar37;
  uVar41 = SUB168(auVar2 * auVar18,8);
  auVar3._8_8_ = 0;
  auVar3._0_8_ = uVar41;
  auVar19._8_8_ = 0;
  auVar19._0_8_ = uVar38;
  uVar44 = 0xc000000000000000 - SUB168(auVar3 * auVar19,8);
  auVar4._8_8_ = 0;
  auVar4._0_8_ = uVar44;
  auVar20._8_8_ = 0;
  auVar20._0_8_ = uVar38;
  auVar5._8_8_ = 0;
  auVar5._0_8_ = uVar41;
  auVar21._8_8_ = 0;
  auVar21._0_8_ = uVar44;
  uVar38 = SUB168(auVar4 * auVar20,8) << 1;
  auVar6._8_8_ = 0;
  auVar6._0_8_ = SUB168(auVar5 * auVar21,8) << 1;
  auVar22._8_8_ = 0;
  auVar22._0_8_ = uVar38;
  auVar7._8_8_ = 0;
  auVar7._0_8_ = uVar38;
  auVar23._8_8_ = 0;
  auVar23._0_8_ = 0xc000000000000000 - SUB168(auVar6 * auVar22,8);
  uVar38 = SUB168(auVar7 * auVar23,8);
  uVar42 = uVar38 >> 0x17 & 0xffffffffff;
  uVar44 = (uVar38 & 0x7fffff) * 0x20000;
  auVar8._8_8_ = 0;
  auVar8._0_8_ = uVar42;
  auVar24._8_8_ = 0;
  auVar24._0_8_ = uVar1 & 0xffffff8000;
  auVar9._8_8_ = 0;
  auVar9._0_8_ = uVar44;
  auVar25._8_8_ = 0;
  auVar25._0_8_ = uVar40;
  uVar46 = uVar42 * (uVar1 & 0xffffff8000) >> 0x28 | SUB168(auVar8 * auVar24,8) << 0x18;
  auVar10._8_8_ = 0;
  auVar10._0_8_ = uVar42;
  auVar26._8_8_ = 0;
  auVar26._0_8_ = uVar40;
  uVar41 = SUB168(auVar10 * auVar26,8);
  uVar45 = uVar44 * uVar40 >> 0x28 | SUB168(auVar9 * auVar25,8) << 0x18;
  uVar38 = uVar46 + uVar42 * uVar40;
  if (CARRY8(uVar46,uVar42 * uVar40)) {
    uVar41 = uVar41 + 1;
  }
  uVar40 = uVar38 + uVar45;
  if (CARRY8(uVar38,uVar45)) {
    uVar41 = uVar41 + 1;
  }
  uVar45 = uVar40 & 0xffffffffff;
  uVar40 = uVar40 >> 0x28 | (uVar41 & 0xffff) << 0x18;
  auVar11._8_8_ = 0;
  auVar11._0_8_ = uVar45;
  auVar27._8_8_ = 0;
  auVar27._0_8_ = uVar42;
  auVar12._8_8_ = 0;
  auVar12._0_8_ = uVar40;
  auVar28._8_8_ = 0;
  auVar28._0_8_ = uVar44;
  auVar13._8_8_ = 0;
  auVar13._0_8_ = uVar40;
  auVar29._8_8_ = 0;
  auVar29._0_8_ = uVar42;
  lVar43 = SUB168(auVar13 * auVar29,8);
  uVar41 = uVar40 * uVar44 >> 0x28 | SUB168(auVar12 * auVar28,8) << 0x18;
  uVar44 = uVar45 * uVar42 >> 0x28 | SUB168(auVar11 * auVar27,8) << 0x18;
  uVar38 = uVar40 * uVar42 + uVar41;
  if (CARRY8(uVar40 * uVar42,uVar41)) {
    lVar43 = lVar43 + 1;
  }
  lVar39 = uVar38 + uVar44;
  if (CARRY8(uVar38,uVar44)) {
    lVar43 = lVar43 + 1;
  }
  uVar38 = -lVar39;
  uVar42 = uVar38 & 0xffffffffff;
  uVar41 = uVar38 >> 0x28 | (-(lVar43 + (ulonglong)(lVar39 != 0)) - 0x4000 & 0xffff) << 0x18;
  auVar14._8_8_ = 0;
  auVar14._0_8_ = uVar42;
  auVar30._8_8_ = 0;
  auVar30._0_8_ = uVar40;
  auVar15._8_8_ = 0;
  auVar15._0_8_ = uVar41;
  auVar31._8_8_ = 0;
  auVar31._0_8_ = uVar45;
  auVar16._8_8_ = 0;
  auVar16._0_8_ = uVar41;
  auVar32._8_8_ = 0;
  auVar32._0_8_ = uVar40;
  lVar43 = SUB168(auVar16 * auVar32,8);
  uVar44 = uVar41 * uVar45 >> 0x28 | SUB168(auVar15 * auVar31,8) << 0x18;
  uVar42 = uVar42 * uVar40 >> 0x28 | SUB168(auVar14 * auVar30,8) << 0x18;
  uVar38 = uVar41 * uVar40 + uVar44;
  if (CARRY8(uVar41 * uVar40,uVar44)) {
    lVar43 = lVar43 + 1;
  }
  uVar41 = uVar38 + uVar42;
  if (CARRY8(uVar38,uVar42)) {
    lVar43 = lVar43 + 1;
  }
  uVar38 = uVar41 - 4;
  uVar41 = lVar43 + -1 + (ulonglong)(3 < uVar41);
  uVar40 = uVar38 >> 0xe;
  uVar46 = uVar40 | uVar41 << 0x32;
  uVar45 = uVar41 >> 0xe & 3;
  uVar40 = uVar40 & 0xffffffffff;
  uVar42 = uVar46 - (uVar1 << 0x30);
  uVar47 = uVar46 * (uVar38 >> 0x36 | (uVar41 & 0xffff) << 10);
  auVar17._8_8_ = 0;
  auVar17._0_8_ = uVar40;
  auVar33._8_8_ = 0;
  auVar33._0_8_ = uVar40;
  uVar38 = uVar47 << 0x29;
  uVar41 = uVar42 + uVar38;
  uVar44 = uVar41 + uVar40 * uVar40;
  uVar41 = (uVar45 - (uVar37 + (uVar46 < uVar1 << 0x30))) + (uVar47 >> 0x17) +
           (ulonglong)CARRY8(uVar42,uVar38) + SUB168(auVar17 * auVar33,8) +
           (ulonglong)CARRY8(uVar41,uVar40 * uVar40);
  lVar43 = uVar46 + uVar44;
  uVar38 = uVar45 + uVar41 + (ulonglong)CARRY8(uVar46,uVar44);
  if (lVar43 == -1) {
    uVar38 = uVar38 + 1;
  }
  lVar39 = ((ulonglong)pcVar35 >> 1) + 0x1fff +
           (ulonglong)(0x7fffffffffffffff < (ulonglong)((longlong)pcVar35 << 0x3f));
  local_40 = (compiler_rt_f80__struct_2_Abi *)
             (uVar46 + ((uVar41 & 0x8000) >> 0xf) | 0x8000000000000000);
  if (lVar43 == -1 && (uVar38 & 0xffff) == 0) {
    uVar36 = (uint)lVar39 & 0xffff;
  }
  else {
    local_28 = ((ushort)uVar38 ^ (ushort)uVar41) & 0x8000 | 1;
    local_38 = (undefined2)lVar39;
    local_30 = 0x8000000000000000;
    add_f80((float10 *)&local_20,(float10 *)&local_40,(float10 *)&local_30);
    uVar36 = (uint)local_18;
    local_40 = local_20;
  }
LAB_14000c318:
  cVar48._8_4_ = uVar36;
  cVar48.mantissa = (ulong64)local_40;
  cVar48._12_4_ = 0;
  return cVar48;
}

