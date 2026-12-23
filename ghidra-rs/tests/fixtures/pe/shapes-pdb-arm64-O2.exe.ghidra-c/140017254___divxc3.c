
undefined1
__divxc3(compiler_rt_complexAbi_f80_compiler_rt_f80__struct_2__Abi *param_1,
        compiler_rt_f80__struct_2_Abi *param_2,compiler_rt_f80__struct_2_Abi *param_3,
        compiler_rt_f80__struct_2_Abi *param_4,compiler_rt_f80__struct_2_Abi *param_5)

{
  uint uVar1;
  compiler_rt_f80__struct_2_Abi *pcVar2;
  compiler_rt_f80__struct_2_Abi *pcVar3;
  compiler_rt_f80__struct_2_Abi cVar4;
  ushort uVar5;
  bool bVar6;
  bool bVar7;
  uint in_w5;
  compiler_rt_f80__struct_2_Abi *in_x6;
  uint in_w7;
  int iVar8;
  ulong64 *in_x8;
  ulonglong uVar9;
  undefined8 *puVar10;
  compiler_rt_f80__struct_2_Abi **ppcVar11;
  ulong64 *puVar12;
  ulonglong uVar13;
  uint uVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  compiler_rt_f80__struct_2_Abi cVar17;
  compiler_rt_f80__struct_2_Abi cVar18;
  compiler_rt_f80__struct_2_Abi cVar19;
  int local_194;
  ulonglong local_160;
  compiler_rt_f80__struct_2_Abi *local_130;
  undefined2 local_128;
  compiler_rt_f80__struct_2_Abi *local_120;
  ushort local_118;
  uint local_116;
  ushort local_112;
  undefined1 local_110 [16];
  compiler_rt_f80__struct_2_Abi *local_100;
  ushort local_f8;
  uint local_f6;
  ushort local_f2;
  compiler_rt_f80__struct_2_Abi local_f0;
  ulong64 local_e0;
  undefined8 uStack_d8;
  compiler_rt_f80__struct_2_Abi local_d0;
  ulong64 local_c0;
  undefined8 uStack_b8;
  undefined8 uStack_b0;
  ulong64 uStack_a8;
  compiler_rt_f80__struct_2_Abi *pcStack_a0;
  undefined1 local_98 [16];
  undefined1 local_88 [16];
  compiler_rt_f80__struct_2_Abi *local_78;
  ushort local_70;
  
  uVar15 = (ulonglong)in_w5;
  uVar16 = (ulonglong)in_w7;
  cVar17 = __fmaxx(param_5,(compiler_rt_f80__struct_2_Abi *)((ulonglong)in_w5 & 0x7fff));
  uVar13 = cVar17.mantissa;
  uVar9 = cVar17._8_8_ & 0x7fff;
  if (uVar9 == 0x7fff) {
    local_194 = -0x80000000;
    if (uVar13 < 0x8000000000000001) {
      local_194 = 0x7fffffff;
    }
    if (1 < local_194 + 0x80000001U) goto LAB_140017368;
LAB_14001733c:
    uVar13 = 0;
    uVar9 = 0;
    iVar8 = 0;
  }
  else {
    iVar8 = (int)uVar9;
    if (iVar8 == 0) {
      if (uVar13 != 0 || uVar9 != 0) {
        uVar9 = uVar13 >> 0x10 | uVar9 << 0x30;
        iVar8 = (int)LZCOUNT(uVar9);
        if (uVar9 == 0) {
          iVar8 = (int)LZCOUNT(uVar13 << 0x30) + 0x40;
        }
        local_194 = -iVar8 + -0x3fee;
        uVar14 = -iVar8 + 0x7fffc013;
        goto joined_r0x000140017364;
      }
      uVar13 = 0;
      uVar9 = 0;
      iVar8 = 0;
      local_194 = -0x80000000;
    }
    else {
      local_194 = iVar8 + -0x3fff;
      uVar14 = iVar8 + 0x7fffc002;
joined_r0x000140017364:
      if (uVar14 < 2) goto LAB_14001733c;
LAB_140017368:
      local_128 = (undefined2)in_w5;
      local_130 = param_5;
      ldexp__func_48((float10 *)&local_120,(float10 *)&local_130,-local_194);
      uVar15 = (ulonglong)local_118;
      local_110._8_2_ = SUB42(in_w7,0);
      ldexp__func_48((float10 *)&local_100,(float10 *)local_110,-local_194);
      uVar16 = (ulonglong)local_f8;
      uVar13 = (ulonglong)local_116 << 0x10 | (ulonglong)local_112 << 0x30;
      uVar9 = (ulonglong)local_f6 << 0x10 | (ulonglong)local_f2 << 0x30;
      param_5 = local_120;
      in_x6 = local_100;
      iVar8 = local_194;
    }
  }
  cVar17 = __mulxf3(param_5,(compiler_rt_f80__struct_2_Abi *)(uVar13 | uVar15 & 0xffff));
  cVar18 = __mulxf3(in_x6,(compiler_rt_f80__struct_2_Abi *)(uVar9 | uVar16 & 0xffff));
  local_88._0_8_ = cVar18.mantissa;
  local_88._8_2_ = cVar18.exponent;
  local_98._8_2_ = cVar17.exponent;
  local_98._0_8_ = cVar17.mantissa;
  add_f80((float10 *)&local_78,(float10 *)local_98,(float10 *)local_88);
  uVar5 = local_70;
  pcVar2 = local_78;
  cVar17 = __mulxf3(&param_1->real,(compiler_rt_f80__struct_2_Abi *)((ulonglong)param_2 & 0xffff));
  cVar18 = __mulxf3(param_3,(compiler_rt_f80__struct_2_Abi *)((ulonglong)param_4 & 0xffff));
  local_88._0_8_ = cVar18.mantissa;
  local_88._8_2_ = cVar18.exponent;
  local_98._8_2_ = cVar17.exponent;
  local_98._0_8_ = cVar17.mantissa;
  add_f80((float10 *)&local_78,(float10 *)local_98,(float10 *)local_88);
  local_f0 = __divxf3(local_78,(compiler_rt_f80__struct_2_Abi *)(ulonglong)local_70);
  ldexp__func_48((float10 *)&local_e0,(float10 *)&local_f0,-iVar8);
  cVar17 = __mulxf3(param_3,(compiler_rt_f80__struct_2_Abi *)((ulonglong)param_4 & 0xffff));
  cVar18 = __mulxf3(&param_1->real,(compiler_rt_f80__struct_2_Abi *)((ulonglong)param_2 & 0xffff));
  local_88._0_8_ = cVar18.mantissa;
  local_88._8_2_ = cVar18.exponent ^ 0x8000;
  local_98._8_2_ = cVar17.exponent;
  local_98._0_8_ = cVar17.mantissa;
  add_f80((float10 *)&local_78,(float10 *)local_98,(float10 *)local_88);
  local_d0 = __divxf3(local_78,(compiler_rt_f80__struct_2_Abi *)(ulonglong)local_70);
  ldexp__func_48((float10 *)&local_c0,(float10 *)&local_d0,-iVar8);
  cVar17._8_8_ = uStack_b8;
  cVar17.mantissa = local_c0;
  cVar4._8_8_ = uStack_b8;
  cVar4.mantissa = local_c0;
  cVar18._8_8_ = uStack_b8;
  cVar18.mantissa = local_c0;
  puVar12 = &uStack_a8;
  ppcVar11 = &pcStack_a0;
  puVar10 = &uStack_b0;
  if ((~(uint)uStack_d8 & 0x7fff) != 0) {
    cVar19._8_8_ = uStack_d8;
    cVar19.mantissa = local_e0;
    goto LAB_140017854;
  }
  if (((local_e0 == 0x8000000000000000) || ((~(uint)uStack_b8 & 0x7fff) != 0)) ||
     (local_c0 == 0x8000000000000000)) {
LAB_140017850:
    ppcVar11 = &pcStack_a0;
    puVar12 = &uStack_a8;
    puVar10 = &uStack_b0;
    cVar19._8_8_ = uStack_d8;
    cVar19.mantissa = local_e0;
    cVar17 = cVar4;
    goto LAB_140017854;
  }
  uVar14 = (uint)param_4;
  if ((((((uVar5 ^ 0xffff) & 0x7fff) == 0) &&
       (pcVar2 != (compiler_rt_f80__struct_2_Abi *)0x8000000000000000)) ||
      (((uVar5 & 0x7fff) != 0 || pcVar2 != (compiler_rt_f80__struct_2_Abi *)0x0 &&
       ((pcVar2 != (compiler_rt_f80__struct_2_Abi *)0x0 || (uVar5 != 0)))))) ||
     (((~(uint)param_2 & 0x7fff) == 0 &&
      (((param_1 != (compiler_rt_complexAbi_f80_compiler_rt_f80__struct_2__Abi *)0x8000000000000000
        && ((~uVar14 & 0x7fff) == 0)) &&
       (param_3 != (compiler_rt_f80__struct_2_Abi *)0x8000000000000000)))))) {
    uVar1 = (uint)param_2 & 0x7fff;
    bVar6 = param_1 !=
            (compiler_rt_complexAbi_f80_compiler_rt_f80__struct_2__Abi *)0x8000000000000000;
    bVar7 = uVar1 != 0x7fff;
    if (((bVar6 || bVar7) &&
        (((uVar14 ^ 0xffffffff) & 0x7fff) != 0 ||
         param_3 != (compiler_rt_f80__struct_2_Abi *)0x8000000000000000)) ||
       ((~(uVar15 & 0x7fff) < 0xffffffffffff8001 &&
         !CARRY8(~(uVar15 & 0x7fff) + 0x7fff,
                 (ulonglong)(param_5 < (compiler_rt_f80__struct_2_Abi *)0x8000000000000000)) ||
        (~(uVar16 & 0x7fff) < 0xffffffffffff8001 &&
         !CARRY8(~(uVar16 & 0x7fff) + 0x7fff,
                 (ulonglong)(in_x6 < (compiler_rt_f80__struct_2_Abi *)0x8000000000000000)))))) {
      ppcVar11 = &pcStack_a0;
      if ((local_194 != 0x7fffffff) ||
         (uVar13 = ~(ulonglong)uVar1,
         uVar13 < 0xffffffffffff8001 &&
         !CARRY8(uVar13 + 0x7fff,
                 (ulonglong)
                 (param_1 <
                 (compiler_rt_complexAbi_f80_compiler_rt_f80__struct_2__Abi *)0x8000000000000000))))
      goto LAB_140017850;
      if (~(ulonglong)(uVar14 & 0x7fff) < 0xffffffffffff8001 &&
          !CARRY8(~(ulonglong)(uVar14 & 0x7fff) + 0x7fff,
                  (ulonglong)(param_3 < (compiler_rt_f80__struct_2_Abi *)0x8000000000000000))) {
        cVar19._8_8_ = uStack_d8;
        cVar19.mantissa = local_e0;
        puVar10 = &uStack_b0;
        puVar12 = &uStack_a8;
        cVar17 = cVar18;
        goto LAB_140017854;
      }
      cVar17 = __mulxf3(&param_1->real,
                        (compiler_rt_f80__struct_2_Abi *)((ulonglong)param_2 & 0xffff));
      cVar18 = __mulxf3(param_3,(compiler_rt_f80__struct_2_Abi *)((ulonglong)param_4 & 0xffff));
      local_88._0_8_ = cVar18.mantissa;
      local_88._8_2_ = cVar18.exponent;
      local_98._8_2_ = cVar17.exponent;
      local_98._0_8_ = cVar17.mantissa;
      add_f80((float10 *)&local_78,(float10 *)local_98,(float10 *)local_88);
      uVar13 = ~(ulonglong)(local_70 & 0x7fff);
      if (0xffffffffffff8000 < uVar13 ||
          CARRY8(uVar13 + 0x7fff,
                 (ulonglong)(local_78 < (compiler_rt_f80__struct_2_Abi *)0x8000000000000001))) {
        if ((ulonglong)(local_70 & 0x7fff) != 0x7fff ||
            local_78 != (compiler_rt_f80__struct_2_Abi *)0x8000000000000000) {
          local_70 = local_70 & 0x8000;
          local_160 = 0;
          goto LAB_140017a2c;
        }
        ppcVar11 = (compiler_rt_f80__struct_2_Abi **)&DAT_14002c340;
        local_160 = 0xc000000000000000;
      }
      else {
        local_160 = (ulonglong)local_78 | 0x4000000000000000;
LAB_140017a2c:
        ppcVar11 = &local_78;
      }
      uVar15 = (ulonglong)*(ushort *)(ppcVar11 + 1);
      cVar17 = __mulxf3(param_3,(compiler_rt_f80__struct_2_Abi *)((ulonglong)param_4 & 0xffff));
      cVar18 = __mulxf3(&param_1->real,
                        (compiler_rt_f80__struct_2_Abi *)((ulonglong)param_2 & 0xffff));
      local_88._0_8_ = cVar18.mantissa;
      local_88._8_2_ = cVar18.exponent ^ 0x8000;
      local_98._8_2_ = cVar17.exponent;
      local_98._0_8_ = cVar17.mantissa;
      add_f80((float10 *)&local_78,(float10 *)local_98,(float10 *)local_88);
      uVar13 = ~(ulonglong)(local_70 & 0x7fff);
      if (0xffffffffffff8000 < uVar13 ||
          CARRY8(uVar13 + 0x7fff,
                 (ulonglong)(local_78 < (compiler_rt_f80__struct_2_Abi *)0x8000000000000001))) {
        if ((ulonglong)(local_70 & 0x7fff) != 0x7fff ||
            local_78 != (compiler_rt_f80__struct_2_Abi *)0x8000000000000000) {
          uVar13 = 0;
          local_70 = local_70 & 0x8000;
          goto LAB_140017af8;
        }
        ppcVar11 = (compiler_rt_f80__struct_2_Abi **)&DAT_14002c340;
        uVar13 = 0xc000000000000000;
      }
      else {
        uVar13 = (ulonglong)local_78 | 0x4000000000000000;
LAB_140017af8:
        ppcVar11 = &local_78;
      }
    }
    else {
      pcVar2 = (compiler_rt_f80__struct_2_Abi *)0x8000000000000000;
      if (bVar6 || bVar7) {
        pcVar2 = (compiler_rt_f80__struct_2_Abi *)0x0;
      }
      uVar13 = 0x3fff;
      if (bVar6 || bVar7) {
        uVar13 = 0;
      }
      bVar6 = (uVar14 & 0x7fff) != 0x7fff;
      uVar9 = 0x3fff;
      if (param_3 != (compiler_rt_f80__struct_2_Abi *)0x8000000000000000 || bVar6) {
        uVar9 = 0;
      }
      pcVar3 = (compiler_rt_f80__struct_2_Abi *)0x8000000000000000;
      if (param_3 != (compiler_rt_f80__struct_2_Abi *)0x8000000000000000 || bVar6) {
        pcVar3 = (compiler_rt_f80__struct_2_Abi *)0x0;
      }
      cVar17 = __mulxf3(pcVar2,(compiler_rt_f80__struct_2_Abi *)
                               (uVar13 | (ulonglong)param_2 & 0x8000));
      cVar18 = __mulxf3(pcVar3,(compiler_rt_f80__struct_2_Abi *)
                               (uVar9 | (ulonglong)param_4 & 0x8000));
      local_88._0_8_ = cVar18.mantissa;
      local_88._8_2_ = cVar18.exponent ^ 0x8000;
      local_98._8_2_ = cVar17.exponent;
      local_98._0_8_ = cVar17.mantissa;
      add_f80((float10 *)&local_78,(float10 *)local_98,(float10 *)local_88);
      uVar15 = ~(ulonglong)(local_70 & 0x7fff);
      if (0xffffffffffff8000 < uVar15 ||
          CARRY8(uVar15 + 0x7fff,
                 (ulonglong)(local_78 < (compiler_rt_f80__struct_2_Abi *)0x8000000000000001))) {
        if (local_78 != (compiler_rt_f80__struct_2_Abi *)0x0 || (ulonglong)(local_70 & 0x7fff) != 0)
        {
          local_70 = local_70 | 0x7fff;
          local_160 = 0x8000000000000000;
          goto LAB_140017964;
        }
        ppcVar11 = (compiler_rt_f80__struct_2_Abi **)&DAT_14002c340;
        local_160 = 0xc000000000000000;
      }
      else {
        local_160 = (ulonglong)local_78 | 0x4000000000000000;
LAB_140017964:
        ppcVar11 = &local_78;
      }
      uVar15 = (ulonglong)*(ushort *)(ppcVar11 + 1);
      cVar17 = __mulxf3(pcVar3,(compiler_rt_f80__struct_2_Abi *)
                               (uVar9 | (ulonglong)param_4 & 0x8000));
      cVar18 = __mulxf3(pcVar2,(compiler_rt_f80__struct_2_Abi *)
                               (uVar13 | (ulonglong)param_2 & 0x8000));
      local_88._0_8_ = cVar18.mantissa;
      local_88._8_2_ = cVar18.exponent ^ 0x8000;
      local_98._8_2_ = cVar17.exponent;
      local_98._0_8_ = cVar17.mantissa;
      add_f80((float10 *)&local_78,(float10 *)local_98,(float10 *)local_88);
      uVar13 = ~(ulonglong)(local_70 & 0x7fff);
      if (0xffffffffffff8000 < uVar13 ||
          CARRY8(uVar13 + 0x7fff,
                 (ulonglong)(local_78 < (compiler_rt_f80__struct_2_Abi *)0x8000000000000001))) {
        if (local_78 == (compiler_rt_f80__struct_2_Abi *)0x0 && (ulonglong)(local_70 & 0x7fff) == 0)
        {
          ppcVar11 = (compiler_rt_f80__struct_2_Abi **)&DAT_14002c340;
          uVar13 = 0xc000000000000000;
        }
        else {
          ppcVar11 = &local_78;
          uVar13 = 0x8000000000000000;
          local_70 = local_70 | 0x7fff;
        }
      }
      else {
        ppcVar11 = &local_78;
        uVar13 = (ulonglong)local_78 | 0x4000000000000000;
      }
    }
    cVar19._8_8_ = uVar15;
    cVar19.mantissa = local_160;
    cVar17.exponent = *(undefined2 *)(ppcVar11 + 1);
    cVar17.mantissa = uVar13;
    cVar17._10_6_ = 0;
  }
  else {
    uVar13 = (ulonglong)((uint)uVar15 | 0x7fff);
    cVar19 = __mulxf3((compiler_rt_f80__struct_2_Abi *)0x8000000000000000,
                      (compiler_rt_f80__struct_2_Abi *)(uVar13 & 0xffff));
    cVar17 = __mulxf3((compiler_rt_f80__struct_2_Abi *)0x8000000000000000,
                      (compiler_rt_f80__struct_2_Abi *)(uVar13 & 0xffff));
  }
  puVar10 = (undefined8 *)local_98;
  puVar12 = (ulong64 *)local_88;
  ppcVar11 = &local_78;
LAB_140017854:
  *puVar10 = cVar17._8_8_;
  *ppcVar11 = cVar19._8_8_;
  *puVar12 = cVar17.mantissa;
  *in_x8 = cVar19.mantissa;
  *(ushort *)(in_x8 + 1) = cVar19.exponent;
  in_x8[2] = cVar17.mantissa;
  *(ushort *)(in_x8 + 3) = cVar17.exponent;
  return (char)cVar17.mantissa;
}

