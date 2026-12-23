
undefined1
__mulxc3(compiler_rt_complexAbi_f80_compiler_rt_f80__struct_2__Abi *param_1,
        compiler_rt_f80__struct_2_Abi *param_2,compiler_rt_f80__struct_2_Abi *param_3,
        compiler_rt_f80__struct_2_Abi *param_4,compiler_rt_f80__struct_2_Abi *param_5)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  longlong lVar4;
  ushort uVar5;
  bool bVar6;
  bool bVar7;
  bool bVar8;
  bool bVar9;
  bool bVar10;
  byte bVar11;
  compiler_rt_complexAbi_f80_compiler_rt_f80__struct_2__Abi *pcVar12;
  compiler_rt_complexAbi_f80_compiler_rt_f80__struct_2__Abi *pcVar13;
  uint in_w5;
  longlong in_x6;
  uint in_w7;
  uint uVar14;
  uint uVar15;
  ulonglong *in_x8;
  ulonglong uVar16;
  ulonglong uVar17;
  undefined8 *puVar18;
  ulonglong *puVar19;
  ulonglong *puVar20;
  ulonglong *puVar21;
  compiler_rt_f80__struct_2_Abi *pcVar22;
  compiler_rt_f80__struct_2_Abi *pcVar23;
  compiler_rt_f80__struct_2_Abi *pcVar24;
  ulonglong uVar25;
  compiler_rt_f80__struct_2_Abi cVar26;
  compiler_rt_f80__struct_2_Abi cVar27;
  compiler_rt_f80__struct_2_Abi cVar28;
  compiler_rt_f80__struct_2_Abi cVar29;
  compiler_rt_f80__struct_2_Abi *local_e0;
  compiler_rt_f80__struct_2_Abi *local_d8;
  ulonglong local_b8;
  ulonglong uStack_b0;
  ulonglong uStack_a8;
  ulonglong uStack_a0;
  undefined1 local_98 [16];
  undefined1 local_88 [16];
  undefined1 local_78 [24];
  
  local_d8 = (compiler_rt_f80__struct_2_Abi *)((ulonglong)param_2 & 0xffff);
  local_e0 = (compiler_rt_f80__struct_2_Abi *)((ulonglong)param_4 & 0xffff);
  uVar14 = in_w5 & 0xffff;
  uVar15 = in_w7 & 0xffff;
  cVar26 = __mulxf3(&param_1->real,(compiler_rt_f80__struct_2_Abi *)((ulonglong)param_2 & 0xffff));
  cVar27 = __mulxf3(param_3,(compiler_rt_f80__struct_2_Abi *)((ulonglong)param_4 & 0xffff));
  cVar28 = __mulxf3(&param_1->real,(compiler_rt_f80__struct_2_Abi *)((ulonglong)param_2 & 0xffff));
  cVar29 = __mulxf3(param_3,(compiler_rt_f80__struct_2_Abi *)((ulonglong)param_4 & 0xffff));
  local_98._8_2_ = cVar26.exponent;
  local_88._8_2_ = cVar27.exponent ^ 0x8000;
  local_98._0_8_ = cVar26.mantissa;
  local_88._0_8_ = cVar27.mantissa;
  add_f80((float10 *)local_78,(float10 *)local_98,(float10 *)local_88);
  local_b8 = local_78._0_8_;
  uVar25 = (ulonglong)(ushort)local_78._8_2_;
  local_98._8_2_ = cVar28.exponent;
  uVar5 = ~local_78._8_2_;
  local_88._8_2_ = cVar29.exponent;
  local_98._0_8_ = cVar28.mantissa;
  local_88._0_8_ = cVar29.mantissa;
  bVar11 = add_f80((float10 *)local_78,(float10 *)local_98,(float10 *)local_88);
  pcVar12 = (compiler_rt_complexAbi_f80_compiler_rt_f80__struct_2__Abi *)(ulonglong)bVar11;
  uVar17 = (ulonglong)(ushort)local_78._8_2_;
  puVar19 = &uStack_b0;
  puVar20 = &uStack_a8;
  puVar21 = &uStack_a0;
  uVar16 = local_78._0_8_;
  if (((uVar5 & 0x7fff) != 0) || (local_b8 == 0x8000000000000000)) goto LAB_140018dd4;
  puVar20 = &uStack_a8;
  puVar19 = &uStack_b0;
  if (((~local_78._8_2_ & 0x7fff) != 0) || (local_78._0_8_ == 0x8000000000000000))
  goto LAB_140018dd4;
  bVar6 = (((uint)param_2 ^ 0xffffffff) & 0x7fff) == 0;
  bVar7 = param_1 != (compiler_rt_complexAbi_f80_compiler_rt_f80__struct_2__Abi *)0x8000000000000000
  ;
  bVar8 = (((uint)param_4 ^ 0xffffffff) & 0x7fff) != 0;
  bVar9 = param_3 != (compiler_rt_f80__struct_2_Abi *)0x8000000000000000;
  if ((bVar8 || bVar9) && (!bVar6 || bVar7)) {
    pcVar12 = param_1;
  }
  else {
    uVar3 = 0x3fff;
    if (!bVar6 || bVar7) {
      uVar3 = 0;
    }
    pcVar12 = (compiler_rt_complexAbi_f80_compiler_rt_f80__struct_2__Abi *)0x8000000000000000;
    if (!bVar6 || bVar7) {
      pcVar12 = (compiler_rt_complexAbi_f80_compiler_rt_f80__struct_2__Abi *)0x0;
    }
    local_d8 = (compiler_rt_f80__struct_2_Abi *)(uVar3 | (ulonglong)param_2 & 0x8000);
    param_3 = (compiler_rt_f80__struct_2_Abi *)0x8000000000000000;
    if ((bVar8 || bVar9) && (bVar6 && !bVar7)) {
      param_3 = (compiler_rt_f80__struct_2_Abi *)0x0;
    }
    uVar3 = 0x3fff;
    if ((bVar8 || bVar9) && (bVar6 && !bVar7)) {
      uVar3 = 0;
    }
    pcVar24 = (compiler_rt_f80__struct_2_Abi *)0x0;
    uVar1 = 0;
    if ((~in_w5 & 0x7fff) != 0 || param_5 == (compiler_rt_f80__struct_2_Abi *)0x8000000000000000) {
      pcVar24 = param_5;
      uVar1 = uVar14;
    }
    param_5 = pcVar24;
    bVar10 = (~in_w7 & 0x7fff) != 0;
    local_e0 = (compiler_rt_f80__struct_2_Abi *)(uVar3 | (ulonglong)param_4 & 0x8000);
    lVar4 = 0;
    if (bVar10 || in_x6 == -0x8000000000000000) {
      lVar4 = in_x6;
    }
    uVar2 = 0;
    if (bVar10 || in_x6 == -0x8000000000000000) {
      uVar2 = uVar15;
    }
    in_x6 = lVar4;
    uVar14 = uVar1;
    uVar15 = uVar2;
  }
  if ((param_5 == (compiler_rt_f80__struct_2_Abi *)0x8000000000000000 && (uVar14 & 0x7fff) == 0x7fff
      ) || ((uVar15 & 0x7fff) == 0x7fff && in_x6 == -0x8000000000000000)) {
    bVar6 = (~(uint)local_d8 & 0x7fff) != 0;
    pcVar24 = (compiler_rt_f80__struct_2_Abi *)((ulonglong)local_d8 & 0x8000);
    if (bVar6 || pcVar12 ==
                 (compiler_rt_complexAbi_f80_compiler_rt_f80__struct_2__Abi *)0x8000000000000000) {
      pcVar24 = local_d8;
    }
    pcVar13 = (compiler_rt_complexAbi_f80_compiler_rt_f80__struct_2__Abi *)0x0;
    if (bVar6 || pcVar12 ==
                 (compiler_rt_complexAbi_f80_compiler_rt_f80__struct_2__Abi *)0x8000000000000000) {
      pcVar13 = pcVar12;
    }
    pcVar23 = (compiler_rt_f80__struct_2_Abi *)((ulonglong)local_e0 & 0x8000);
    pcVar22 = (compiler_rt_f80__struct_2_Abi *)0x0;
    if ((~(uint)local_e0 & 0x7fff) != 0 ||
        param_3 == (compiler_rt_f80__struct_2_Abi *)0x8000000000000000) {
      pcVar23 = local_e0;
      pcVar22 = param_3;
    }
  }
  else if ((bVar8 || bVar9) && (!bVar6 || bVar7)) {
    if ((((((cVar26._8_4_ ^ 0xffffffff) & 0x7fff) != 0 || cVar26.mantissa != 0x8000000000000000) &&
         (((cVar27._8_4_ ^ 0xffffffff) & 0x7fff) != 0 || cVar27.mantissa != 0x8000000000000000)) &&
        (((cVar28._8_4_ ^ 0xffffffff) & 0x7fff) != 0 || cVar28.mantissa != 0x8000000000000000)) &&
       (((cVar29._8_4_ ^ 0xffffffff) & 0x7fff) != 0 || cVar29.mantissa != 0x8000000000000000)) {
      puVar19 = &uStack_b0;
      puVar20 = &uStack_a8;
      puVar21 = &uStack_a0;
      goto LAB_140018dd4;
    }
    bVar6 = (~(uint)local_d8 & 0x7fff) != 0;
    pcVar24 = (compiler_rt_f80__struct_2_Abi *)((ulonglong)local_d8 & 0x8000);
    if (bVar6 || pcVar12 ==
                 (compiler_rt_complexAbi_f80_compiler_rt_f80__struct_2__Abi *)0x8000000000000000) {
      pcVar24 = local_d8;
    }
    pcVar13 = (compiler_rt_complexAbi_f80_compiler_rt_f80__struct_2__Abi *)0x0;
    if (bVar6 || pcVar12 ==
                 (compiler_rt_complexAbi_f80_compiler_rt_f80__struct_2__Abi *)0x8000000000000000) {
      pcVar13 = pcVar12;
    }
    pcVar22 = (compiler_rt_f80__struct_2_Abi *)0x0;
    pcVar23 = (compiler_rt_f80__struct_2_Abi *)((ulonglong)local_e0 & 0x8000);
    if ((~(uint)local_e0 & 0x7fff) != 0 ||
        param_3 == (compiler_rt_f80__struct_2_Abi *)0x8000000000000000) {
      pcVar22 = param_3;
      pcVar23 = local_e0;
    }
  }
  else {
    pcVar13 = pcVar12;
    pcVar22 = param_3;
    pcVar23 = local_e0;
    pcVar24 = local_d8;
  }
  cVar26 = __mulxf3(&pcVar13->real,pcVar24);
  cVar27 = __mulxf3(pcVar22,pcVar23);
  local_88._0_8_ = cVar27.mantissa;
  local_88._8_2_ = cVar27.exponent ^ 0x8000;
  local_98._8_2_ = cVar26.exponent;
  local_98._0_8_ = cVar26.mantissa;
  add_f80((float10 *)local_78,(float10 *)local_98,(float10 *)local_88);
  uVar16 = ~(ulonglong)((ushort)local_78._8_2_ & 0x7fff);
  if (0xffffffffffff8000 < uVar16 ||
      CARRY8(uVar16 + 0x7fff,(ulonglong)((ulonglong)local_78._0_8_ < 0x8000000000000001))) {
    if (local_78._0_8_ != 0 || (ulonglong)((ushort)local_78._8_2_ & 0x7fff) != 0) {
      local_78._8_2_ = local_78._8_2_ | 0x7fff;
      local_b8 = 0x8000000000000000;
      goto LAB_140018d1c;
    }
    puVar18 = &DAT_14002c340;
    local_b8 = 0xc000000000000000;
  }
  else {
    local_b8 = local_78._0_8_ | 0x4000000000000000;
LAB_140018d1c:
    puVar18 = (undefined8 *)local_78;
  }
  uVar25 = (ulonglong)*(ushort *)(puVar18 + 1);
  cVar26 = __mulxf3(&pcVar13->real,pcVar24);
  cVar27 = __mulxf3(pcVar22,pcVar23);
  local_88._0_8_ = cVar27.mantissa;
  local_88._8_2_ = cVar27.exponent;
  local_98._8_2_ = cVar26.exponent;
  local_98._0_8_ = cVar26.mantissa;
  bVar11 = add_f80((float10 *)local_78,(float10 *)local_98,(float10 *)local_88);
  pcVar12 = (compiler_rt_complexAbi_f80_compiler_rt_f80__struct_2__Abi *)(ulonglong)bVar11;
  uVar16 = ~(ulonglong)((ushort)local_78._8_2_ & 0x7fff);
  if (0xffffffffffff8000 < uVar16 ||
      CARRY8(uVar16 + 0x7fff,(ulonglong)((ulonglong)local_78._0_8_ < 0x8000000000000001))) {
    if (local_78._0_8_ != 0 || (ulonglong)((ushort)local_78._8_2_ & 0x7fff) != 0) {
      local_78._8_2_ = local_78._8_2_ | 0x7fff;
      uVar16 = 0x8000000000000000;
      goto LAB_140018dbc;
    }
    puVar18 = &DAT_14002c340;
    uVar16 = 0xc000000000000000;
  }
  else {
    uVar16 = local_78._0_8_ | 0x4000000000000000;
LAB_140018dbc:
    puVar18 = (undefined8 *)local_78;
  }
  uVar17 = (ulonglong)*(ushort *)(puVar18 + 1);
  puVar19 = (ulonglong *)local_98;
  puVar20 = (ulonglong *)local_88;
  puVar21 = (ulonglong *)local_78;
LAB_140018dd4:
  *puVar19 = uVar17;
  *puVar21 = uVar25;
  *puVar20 = uVar16;
  *in_x8 = local_b8;
  *(short *)(in_x8 + 1) = (short)uVar25;
  in_x8[2] = uVar16;
  *(short *)(in_x8 + 3) = (short)uVar17;
  return (char)pcVar12;
}

