
undefined1 tanx(float10 *param_1,float10 *param_2,float10 *param_3,int param_4)

{
  ushort uVar1;
  uint uVar2;
  uint uVar3;
  bool bVar4;
  bool bVar5;
  bool bVar6;
  compiler_rt_f80__struct_2_Abi *pcVar7;
  ushort uVar8;
  undefined1 uVar9;
  compiler_rt_f80__struct_2_Abi *pcVar10;
  compiler_rt_f80__struct_2_Abi *pcVar11;
  compiler_rt_f80__struct_2_Abi *pcVar12;
  ulonglong uVar13;
  compiler_rt_f80__struct_2_Abi **ppcVar14;
  ulonglong uVar15;
  short sVar16;
  compiler_rt_f80__struct_2_Abi *pcVar17;
  ushort uVar18;
  compiler_rt_f80__struct_2_Abi *pcVar19;
  ulonglong uVar20;
  compiler_rt_f80__struct_2_Abi cVar21;
  compiler_rt_f80__struct_2_Abi cVar22;
  compiler_rt_f80__struct_2_Abi *local_d0;
  compiler_rt_f80__struct_2_Abi *local_b0;
  ushort uStack_a8;
  compiler_rt_f80__struct_2_Abi *local_a0;
  ulonglong uStack_98;
  compiler_rt_f80__struct_2_Abi *local_90;
  ushort local_88;
  compiler_rt_f80__struct_2_Abi *local_80;
  ushort local_78;
  compiler_rt_f80__struct_2_Abi *local_70;
  ushort local_68;
  
  uVar1 = *(ushort *)((longlong)param_2 + 8);
  pcVar17 = *(compiler_rt_f80__struct_2_Abi **)param_2;
  local_d0 = *(compiler_rt_f80__struct_2_Abi **)param_3;
  uVar18 = *(ushort *)((longlong)param_3 + 8);
  uVar3 = (uint)(short)uVar1;
  uVar20 = (ulonglong)uVar3;
  uVar13 = (ulonglong)*(uint6 *)((longlong)param_2 + 10);
  uVar15 = (ulonglong)uVar1 & 0x7fff;
  if ((((int)uVar15 == 0x7fff) && (pcVar17 != (compiler_rt_f80__struct_2_Abi *)0x8000000000000000))
     || (((pcVar17 != (compiler_rt_f80__struct_2_Abi *)0xaca18bd66277c45d || ((int)uVar15 != 0x3ffe)
          ) && (0xffffffffffffc001 < ~uVar15 ||
                CARRY8(~uVar15 + 0x3ffe,
                       (ulonglong)(pcVar17 < (compiler_rt_f80__struct_2_Abi *)0xaca18bd66277c45d))))
        )) {
    bVar5 = false;
    bVar4 = false;
  }
  else {
    bVar5 = pcVar17 != (compiler_rt_f80__struct_2_Abi *)0x0;
    bVar6 = (uVar1 & 0x7fff) != 0;
    local_78 = (ushort)uVar15;
    if (!bVar5 && !bVar6) {
      local_78 = uVar1;
    }
    local_88 = 0x3ffe;
    local_78 = local_78 ^ 0x8000;
    local_90 = (compiler_rt_f80__struct_2_Abi *)0xc90fdaa22168c235;
    local_80 = pcVar17;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    uVar1 = local_68;
    pcVar17 = local_70;
    bVar4 = (bVar5 || bVar6) && (int)uVar3 < 0;
    local_90 = (compiler_rt_f80__struct_2_Abi *)0xece675d1fc8f8cbb;
    local_78 = uVar18;
    if (!bVar5 && !bVar6 || (int)uVar3 >= 0) {
      local_78 = uVar18 ^ 0x8000;
    }
    local_88 = 0xbfbc;
    local_80 = local_d0;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    local_90 = pcVar17;
    local_88 = uVar1;
    local_80 = local_70;
    local_78 = local_68;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    uVar20 = (ulonglong)local_68;
    uVar13 = 0;
    local_d0 = (compiler_rt_f80__struct_2_Abi *)0x0;
    uVar18 = 0;
    bVar5 = true;
    pcVar17 = local_70;
  }
  cVar21 = __mulxf3(pcVar17,(compiler_rt_f80__struct_2_Abi *)(uVar20 & 0xffff | uVar13 << 0x10));
  pcVar11 = cVar21._8_8_;
  pcVar19 = (compiler_rt_f80__struct_2_Abi *)cVar21.mantissa;
  cVar21 = __mulxf3(pcVar19,pcVar11);
  pcVar12 = cVar21._8_8_;
  pcVar10 = (compiler_rt_f80__struct_2_Abi *)cVar21.mantissa;
  cVar21 = __mulxf3(pcVar10,pcVar12);
  local_80 = (compiler_rt_f80__struct_2_Abi *)cVar21.mantissa;
  local_78 = cVar21.exponent;
  local_88 = 0x3fee;
  local_90 = (compiler_rt_f80__struct_2_Abi *)0x835ac8a0d3659800;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  cVar21 = __mulxf3(pcVar10,pcVar12);
  local_80 = (compiler_rt_f80__struct_2_Abi *)cVar21.mantissa;
  local_78 = cVar21.exponent;
  local_88 = 0x3fef;
  local_90 = (compiler_rt_f80__struct_2_Abi *)0x97af2b1f2a43f000;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  cVar21 = __mulxf3(pcVar10,pcVar12);
  local_80 = (compiler_rt_f80__struct_2_Abi *)cVar21.mantissa;
  local_78 = cVar21.exponent;
  local_88 = 0x3ff1;
  local_90 = (compiler_rt_f80__struct_2_Abi *)0xcbbf7e134037a000;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  cVar21 = __mulxf3(pcVar10,pcVar12);
  local_80 = (compiler_rt_f80__struct_2_Abi *)cVar21.mantissa;
  local_78 = cVar21.exponent;
  local_88 = 0x3ff4;
  local_90 = (compiler_rt_f80__struct_2_Abi *)0x9aac9ac342dc1800;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  cVar21 = __mulxf3(pcVar10,pcVar12);
  local_80 = (compiler_rt_f80__struct_2_Abi *)cVar21.mantissa;
  local_78 = cVar21.exponent;
  local_88 = 0x3ff6;
  local_90 = (compiler_rt_f80__struct_2_Abi *)0xeb69e8c2ebffc000;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  cVar21 = __mulxf3(pcVar10,pcVar12);
  local_80 = (compiler_rt_f80__struct_2_Abi *)cVar21.mantissa;
  local_78 = cVar21.exponent;
  local_88 = 0x3ff9;
  local_90 = (compiler_rt_f80__struct_2_Abi *)0xb327a441660e1000;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  cVar21 = __mulxf3(pcVar10,pcVar12);
  local_80 = (compiler_rt_f80__struct_2_Abi *)cVar21.mantissa;
  local_78 = cVar21.exponent;
  local_90 = (compiler_rt_f80__struct_2_Abi *)0x88888888888893c3;
  local_88 = 0x3ffc;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  uVar1 = local_68;
  pcVar7 = local_70;
  cVar21 = __mulxf3(pcVar10,pcVar12);
  local_80 = (compiler_rt_f80__struct_2_Abi *)cVar21.mantissa;
  local_78 = cVar21.exponent;
  local_88 = 0x3fec;
  local_90 = (compiler_rt_f80__struct_2_Abi *)0xa2606c066344b000;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  cVar21 = __mulxf3(pcVar10,pcVar12);
  local_80 = (compiler_rt_f80__struct_2_Abi *)cVar21.mantissa;
  local_78 = cVar21.exponent;
  local_88 = 0x3ff0;
  local_90 = (compiler_rt_f80__struct_2_Abi *)0xa13ad04d9e756000;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  cVar21 = __mulxf3(pcVar10,pcVar12);
  local_80 = (compiler_rt_f80__struct_2_Abi *)cVar21.mantissa;
  local_78 = cVar21.exponent;
  local_88 = 0x3ff2;
  local_90 = (compiler_rt_f80__struct_2_Abi *)0xfab1210135adf000;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  cVar21 = __mulxf3(pcVar10,pcVar12);
  local_80 = (compiler_rt_f80__struct_2_Abi *)cVar21.mantissa;
  local_78 = cVar21.exponent;
  local_88 = 0x3ff5;
  local_90 = (compiler_rt_f80__struct_2_Abi *)0xbed1aa551fcb5800;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  cVar21 = __mulxf3(pcVar10,pcVar12);
  local_80 = (compiler_rt_f80__struct_2_Abi *)cVar21.mantissa;
  local_78 = cVar21.exponent;
  local_88 = 0x3ff8;
  local_90 = (compiler_rt_f80__struct_2_Abi *)0x91371aae0bb09000;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  cVar21 = __mulxf3(pcVar10,pcVar12);
  local_80 = (compiler_rt_f80__struct_2_Abi *)cVar21.mantissa;
  local_78 = cVar21.exponent;
  local_88 = 0x3ffa;
  local_90 = (compiler_rt_f80__struct_2_Abi *)0xdd0dd0dd0dc13ba2;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  cVar21 = __mulxf3(pcVar19,pcVar11);
  cVar22 = __mulxf3(pcVar19,pcVar11);
  local_78 = cVar21.exponent;
  local_90 = pcVar7;
  local_88 = uVar1;
  local_80 = (compiler_rt_f80__struct_2_Abi *)cVar21.mantissa;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  cVar21 = __mulxf3((compiler_rt_f80__struct_2_Abi *)cVar22.mantissa,cVar22._8_8_);
  local_90 = (compiler_rt_f80__struct_2_Abi *)cVar21.mantissa;
  local_88 = cVar21.exponent;
  local_80 = local_d0;
  local_78 = uVar18;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  cVar21 = __mulxf3(pcVar19,pcVar11);
  local_80 = (compiler_rt_f80__struct_2_Abi *)cVar21.mantissa;
  local_78 = cVar21.exponent;
  local_90 = local_d0;
  local_88 = uVar18;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  uVar18 = local_68;
  pcVar7 = local_70;
  cVar21 = __mulxf3((compiler_rt_f80__struct_2_Abi *)0xaaaaaaaaaaaaaaa5,
                    (compiler_rt_f80__struct_2_Abi *)0x3ffd);
  local_80 = (compiler_rt_f80__struct_2_Abi *)cVar21.mantissa;
  local_78 = cVar21.exponent;
  local_90 = pcVar7;
  local_88 = uVar18;
  add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  uVar1 = local_68;
  pcVar7 = local_70;
  uVar18 = (ushort)uVar20;
  local_80 = local_70;
  local_78 = local_68;
  local_90 = pcVar17;
  local_88 = uVar18;
  uVar9 = add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
  uVar8 = local_68;
  pcVar19 = local_70;
  if (bVar5) {
    uVar2 = param_4 * -2 + 1;
    uVar3 = -uVar2;
    if (-1 < (int)uVar2) {
      uVar3 = uVar2;
    }
    sVar16 = 0x3fff;
    if (param_4 != 0) {
      sVar16 = -0x4001;
    }
    sVar16 = sVar16 + (short)(uVar3 >> 1);
    cVar21 = __mulxf3(local_70,(compiler_rt_f80__struct_2_Abi *)(ulonglong)local_68);
    local_88 = uVar8;
    local_90 = pcVar19;
    local_80 = (compiler_rt_f80__struct_2_Abi *)0x8000000000000000;
    local_78 = sVar16;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    cVar21 = __divxf3((compiler_rt_f80__struct_2_Abi *)cVar21.mantissa,cVar21._8_8_);
    local_80 = (compiler_rt_f80__struct_2_Abi *)cVar21.mantissa;
    local_78 = cVar21.exponent ^ 0x8000;
    local_90 = pcVar7;
    local_88 = uVar1;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    local_80 = local_70;
    local_78 = local_68;
    local_90 = pcVar17;
    local_88 = uVar18;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    cVar21 = __mulxf3((compiler_rt_f80__struct_2_Abi *)0x8000000000000000,
                      (compiler_rt_f80__struct_2_Abi *)0x4000);
    local_80 = (compiler_rt_f80__struct_2_Abi *)cVar21.mantissa;
    local_78 = cVar21.exponent ^ 0x8000;
    local_90 = (compiler_rt_f80__struct_2_Abi *)0x8000000000000000;
    local_88 = sVar16;
    uVar9 = add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    if (bVar4) {
      local_b0 = local_70;
      ppcVar14 = &local_b0;
      uStack_a8 = local_68 ^ 0x8000;
    }
    else {
      local_a0 = local_70;
      uStack_98 = (ulonglong)local_68;
      ppcVar14 = &local_a0;
    }
    pcVar17 = *ppcVar14;
    *(compiler_rt_f80__struct_2_Abi **)((longlong)param_1 + 8) = ppcVar14[1];
    *(compiler_rt_f80__struct_2_Abi **)param_1 = pcVar17;
  }
  else if (param_4 == 0) {
    *(compiler_rt_f80__struct_2_Abi **)param_1 = local_70;
    *(compiler_rt_f80__struct_2_Abi **)((longlong)param_1 + 8) =
         (compiler_rt_f80__struct_2_Abi *)(ulonglong)local_68;
  }
  else {
    local_90 = local_70;
    local_88 = local_68;
    local_80 = (compiler_rt_f80__struct_2_Abi *)0x8000000000000000;
    local_78 = 0x401f;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    local_80 = (compiler_rt_f80__struct_2_Abi *)0x8000000000000000;
    local_90 = local_70;
    local_88 = local_68;
    local_78 = 0xc01f;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    local_78 = uVar18 ^ 0x8000;
    local_90 = local_70;
    local_88 = local_68;
    local_80 = pcVar17;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    local_90 = pcVar7;
    local_78 = local_68 ^ 0x8000;
    local_88 = uVar1;
    local_80 = local_70;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    cVar21 = __divxf3((compiler_rt_f80__struct_2_Abi *)0x8000000000000000,
                      (compiler_rt_f80__struct_2_Abi *)0xbfff);
    local_80 = (compiler_rt_f80__struct_2_Abi *)0x8000000000000000;
    local_88 = cVar21.exponent;
    local_78 = 0x401f;
    local_90 = (compiler_rt_f80__struct_2_Abi *)cVar21.mantissa;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    local_80 = (compiler_rt_f80__struct_2_Abi *)0x8000000000000000;
    local_90 = local_70;
    local_88 = local_68;
    local_78 = 0xc01f;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    uVar18 = local_68;
    pcVar17 = local_70;
    pcVar19 = (compiler_rt_f80__struct_2_Abi *)(ulonglong)local_68;
    cVar22 = __mulxf3(local_70,pcVar19);
    local_80 = (compiler_rt_f80__struct_2_Abi *)cVar22.mantissa;
    local_78 = cVar22.exponent;
    local_90 = (compiler_rt_f80__struct_2_Abi *)0x8000000000000000;
    local_88 = 0x3fff;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    uVar1 = local_68;
    pcVar7 = local_70;
    cVar22 = __mulxf3(pcVar17,pcVar19);
    local_80 = (compiler_rt_f80__struct_2_Abi *)cVar22.mantissa;
    local_78 = cVar22.exponent;
    local_90 = pcVar7;
    local_88 = uVar1;
    add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    cVar21 = __mulxf3((compiler_rt_f80__struct_2_Abi *)cVar21.mantissa,cVar21._8_8_);
    local_80 = (compiler_rt_f80__struct_2_Abi *)cVar21.mantissa;
    local_78 = cVar21.exponent;
    local_90 = pcVar17;
    local_88 = uVar18;
    uVar9 = add_f80((float10 *)&local_70,(float10 *)&local_90,(float10 *)&local_80);
    *(compiler_rt_f80__struct_2_Abi **)param_1 = local_70;
    *(ulonglong *)((longlong)param_1 + 8) = (ulonglong)local_68;
  }
  return uVar9;
}

