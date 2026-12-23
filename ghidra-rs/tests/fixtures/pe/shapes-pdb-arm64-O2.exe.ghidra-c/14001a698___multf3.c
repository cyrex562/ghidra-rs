
compiler_rt_f128__struct_0_Abi__struct_1
__multf3(compiler_rt_f128__struct_0_Abi__struct_1 *param_1,
        compiler_rt_f128__struct_0_Abi__struct_1 *param_2)

{
  ulonglong uVar1;
  int iVar2;
  uint uVar3;
  bool bVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong in_x2;
  ulonglong uVar7;
  ulonglong in_x3;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  uint uVar14;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar15;
  uint uVar16;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar17;
  ulonglong uVar18;
  ulonglong uVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  int iVar22;
  ulonglong uVar23;
  ulonglong uVar24;
  ulonglong uVar25;
  ulonglong uVar26;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar27;
  ulonglong uVar28;
  ulonglong uVar29;
  ulonglong uVar30;
  compiler_rt_f128__struct_0_Abi__struct_1 local_40;
  
  pcVar15 = &local_40;
  uVar14 = (ushort)((ulonglong)param_2 >> 0x30) & 0x7fff;
  uVar16 = (ushort)(in_x3 >> 0x30) & 0x7fff;
  uVar23 = (ulonglong)param_2 >> 0x20 & 0xffff;
  uVar19 = in_x3 & 0xffffffffffff;
  local_40.hi = (in_x3 ^ (ulonglong)param_2) & 0x8000000000000000;
  pcVar17 = (compiler_rt_f128__struct_0_Abi__struct_1 *)((ulonglong)param_2 & 0xffffffffffff);
  if ((uVar14 - 0x7fff < 0xffff8002) || (uVar16 - 0x7fff < 0xffff8002)) {
    uVar21 = (ulonglong)param_2 & 0x7fffffffffffffff;
    if (uVar21 < 0x7fff000000000001 &&
        !CARRY8(uVar21 + 0x8000ffffffffffff,
                (ulonglong)(param_1 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0))) {
      uVar8 = in_x3 & 0x7fffffffffffffff;
      if (uVar8 < 0x7fff000000000001 && !CARRY8(uVar8 + 0x8000ffffffffffff,(ulonglong)(in_x2 != 0)))
      {
        if (param_1 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 &&
            uVar21 == 0x7fff000000000000) {
          if (in_x2 == 0 && uVar8 == 0) {
LAB_14001a9ac:
            pcVar15 = (compiler_rt_f128__struct_0_Abi__struct_1 *)&DAT_140026908;
            goto LAB_14001a980;
          }
        }
        else {
          if (in_x2 != 0 || uVar8 != 0x7fff000000000000) {
            if ((param_1 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 || uVar21 != 0) &&
               (in_x2 != 0 || uVar8 != 0)) {
              if (uVar21 >> 0x30 == 0) {
                iVar22 = (int)LZCOUNT(pcVar17);
                if (pcVar17 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) {
                  iVar22 = (int)LZCOUNT(param_1) + 0x40;
                }
                uVar21 = (ulonglong)param_1 >> 1;
                uVar3 = iVar22 - 0xf;
                uVar23 = (longlong)pcVar17 << ((ulonglong)uVar3 & 0x3f);
                pcVar27 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                          ((longlong)param_1 << ((ulonglong)uVar3 & 0x3f));
                pcVar17 = pcVar27;
                param_1 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
                if ((uVar3 & 0x40) == 0) {
                  pcVar17 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                            (uVar23 | uVar21 >> ((ulonglong)~uVar3 & 0x3f));
                  param_1 = pcVar27;
                }
                iVar22 = 1 - (uVar3 & 0xff);
                uVar23 = (ulonglong)pcVar17 >> 0x20;
              }
              else {
                iVar22 = 0;
              }
              if (uVar8 >> 0x30 == 0) {
                iVar2 = (int)LZCOUNT(uVar19);
                if (uVar19 == 0) {
                  iVar2 = (int)LZCOUNT(in_x2) + 0x40;
                }
                uVar8 = in_x2 >> 1;
                uVar3 = iVar2 - 0xf;
                uVar21 = uVar19 << ((ulonglong)uVar3 & 0x3f);
                uVar6 = in_x2 << ((ulonglong)uVar3 & 0x3f);
                uVar19 = uVar6;
                in_x2 = 0;
                if ((uVar3 & 0x40) == 0) {
                  uVar19 = uVar21 | uVar8 >> ((ulonglong)~uVar3 & 0x3f);
                  in_x2 = uVar6;
                }
                iVar22 = (iVar22 - (uVar3 & 0xff)) + 1;
              }
              goto LAB_14001a6ec;
            }
            goto LAB_14001a888;
          }
          if (param_1 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 && uVar21 == 0)
          goto LAB_14001a9ac;
        }
LAB_14001a884:
        local_40.hi = local_40.hi | 0x7fff000000000000;
LAB_14001a888:
        local_40.lo = 0;
      }
      else {
        local_40.hi = in_x3 | 0x800000000000;
      }
    }
    else {
      local_40.hi = (ulonglong)param_2 | 0x800000000000;
      local_40.lo = (ulong64)param_1;
    }
  }
  else {
    iVar22 = 0;
LAB_14001a6ec:
    uVar26 = in_x2 << 0xf;
    uVar5 = in_x2 >> 0x11 & 0xffffffff;
    uVar9 = (ulonglong)param_1 >> 0x20;
    uVar23 = uVar23 | 0x10000;
    uVar18 = in_x2 >> 0x31;
    uVar25 = uVar19 << 0xf;
    uVar29 = uVar5 * ((ulonglong)param_1 & 0xffffffff);
    uVar12 = uVar23 * (uVar26 & 0xffffffff);
    uVar7 = uVar18 | uVar25 & 0xffffffff;
    uVar10 = (uVar26 & 0xffffffff) * uVar9;
    uVar20 = uVar19 >> 0x11 & 0xffffffff | 0x80000000;
    uVar8 = ((ulonglong)pcVar17 & 0xffffffff) * (uVar26 & 0xffffffff);
    uVar19 = uVar10 + uVar29;
    uVar6 = ((ulonglong)pcVar17 & 0xffffffff) * uVar5;
    uVar28 = uVar20 * ((ulonglong)param_1 & 0xffffffff);
    uVar21 = uVar8 + uVar5 * uVar9;
    uVar11 = uVar7 * uVar23;
    uVar30 = (ulonglong)CARRY8(uVar8,uVar5 * uVar9);
    uVar7 = uVar7 * uVar9;
    uVar8 = uVar12 + uVar6;
    uVar13 = uVar20 * ((ulonglong)pcVar17 & 0xffffffff);
    uVar12 = (ulonglong)CARRY8(uVar12,uVar6);
    uVar6 = uVar8 + uVar28;
    if (CARRY8(uVar8,uVar28)) {
      uVar12 = uVar12 + 1;
    }
    uVar8 = uVar6 + uVar7;
    uVar28 = (uVar18 | uVar25 & 0xffffffff) * ((ulonglong)pcVar17 & 0xffffffff);
    if (CARRY8(uVar6,uVar7)) {
      uVar12 = uVar12 + 1;
    }
    uVar7 = uVar11 + uVar13;
    uVar1 = uVar20 * uVar9 + uVar23 * uVar5;
    uVar24 = (uVar18 | uVar25 & 0xffffffff) * ((ulonglong)param_1 & 0xffffffff);
    uVar18 = uVar1 + uVar28;
    uVar6 = uVar7 << 0x20;
    uVar25 = uVar18 + uVar6;
    uVar26 = (uVar26 & 0xffffffff) * ((ulonglong)param_1 & 0xffffffff);
    uVar23 = uVar20 * uVar23 + (ulonglong)CARRY8(uVar20 * uVar9,uVar23 * uVar5) +
             (ulonglong)CARRY8(uVar1,uVar28) +
             (uVar7 >> 0x20 | (ulonglong)CARRY8(uVar11,uVar13) << 0x20) +
             (ulonglong)CARRY8(uVar18,uVar6);
    uVar5 = uVar19 >> 0x20 | (ulonglong)CARRY8(uVar10,uVar29) << 0x20;
    uVar18 = uVar25 + uVar30 + (ulonglong)CARRY8(uVar21,uVar24);
    uVar6 = uVar8 << 0x20;
    uVar8 = uVar8 >> 0x20 | uVar12 << 0x20;
    if (CARRY8(uVar25,uVar30) || CARRY8(uVar25 + uVar30,(ulonglong)CARRY8(uVar21,uVar24))) {
      uVar23 = uVar23 + 1;
    }
    uVar12 = uVar21 + uVar24 + uVar5;
    uVar5 = (ulonglong)CARRY8(uVar21 + uVar24,uVar5);
    uVar19 = uVar19 << 0x20;
    uVar21 = uVar26 + uVar19;
    uVar25 = uVar12 + uVar6 + (ulonglong)CARRY8(uVar26,uVar19);
    uVar19 = uVar18 + uVar8;
    if (CARRY8(uVar18,uVar8)) {
      uVar23 = uVar23 + 1;
    }
    uVar8 = uVar19 + uVar5 + (ulonglong)CARRY8(uVar12,uVar6);
    if (CARRY8(uVar19,uVar5) || CARRY8(uVar19 + uVar5,(ulonglong)CARRY8(uVar12,uVar6))) {
      uVar23 = uVar23 + 1;
    }
    uVar14 = uVar14 + uVar16 + iVar22 + -0x3fff;
    if ((uVar23 >> 0x30 & 1) == 0) {
      uVar23 = uVar8 >> 0x3f | uVar23 << 1;
      uVar8 = uVar25 >> 0x3f | uVar8 * 2;
      uVar25 = uVar21 >> 0x3f | uVar25 * 2;
      uVar21 = uVar21 * 2;
    }
    else {
      uVar14 = uVar14 + 1;
    }
    if (0x7ffe < (int)uVar14) goto LAB_14001a884;
    uVar16 = uVar14 - 1;
    if ((int)uVar14 < 1) {
      uVar14 = 1 - uVar14;
      uVar19 = (ulonglong)uVar14;
      if (0x7f < uVar14) goto LAB_14001a888;
      uVar10 = (ulonglong)(uVar16 & 0x7f);
      uVar11 = uVar8 >> 1;
      uVar5 = uVar25 >> (uVar19 & 0x3f);
      bVar4 = (uVar14 & 0x40) == 0;
      uVar18 = uVar8 >> (uVar19 & 0x3f);
      uVar7 = uVar23 >> (uVar19 & 0x3f);
      uVar12 = uVar8 << (uVar10 & 0x3f);
      uVar9 = uVar21 << (uVar10 & 0x3f);
      uVar6 = uVar5;
      if (bVar4) {
        uVar6 = (uVar25 << 1) << ((ulonglong)~uVar14 & 0x3f) | uVar21 >> (uVar19 & 0x3f);
      }
      uVar8 = uVar7;
      uVar13 = 0;
      if (bVar4) {
        uVar8 = (uVar23 << 1) << ((ulonglong)~uVar14 & 0x3f) | uVar18;
        uVar13 = uVar5;
      }
      uVar19 = 0;
      if (bVar4) {
        uVar19 = uVar7;
      }
      bVar4 = (uVar16 & 0x40) == 0;
      uVar18 = uVar9;
      uVar5 = 0;
      if (bVar4) {
        uVar18 = uVar25 << (uVar10 & 0x3f) | (uVar21 >> 1) >> ((ulonglong)~uVar16 & 0x3f);
        uVar5 = uVar9;
      }
      uVar25 = uVar12;
      if (bVar4) {
        uVar25 = uVar23 << (uVar10 & 0x3f) | uVar11 >> ((ulonglong)~uVar16 & 0x3f);
      }
      uVar23 = 0;
      if (bVar4) {
        uVar23 = uVar12;
      }
      uVar25 = uVar25 | uVar13;
      uVar21 = uVar23 | uVar6 | (ulonglong)(uVar5 != 0 || uVar18 != 0);
    }
    else {
      uVar19 = uVar23 & 0xffffffffffff | (ulonglong)uVar14 << 0x30;
    }
    uVar6 = (ulonglong)
            (~uVar25 < 0x8000000000000000 &&
            !CARRY8(~uVar25 + 0x8000000000000000,(ulonglong)(uVar21 == 0)));
    uVar23 = uVar8 + uVar6;
    if (CARRY8(uVar8,uVar6)) {
      uVar19 = uVar19 + 1;
    }
    uVar21 = (ulonglong)((uint)(uVar21 == 0 && uVar25 == 0x8000000000000000) & (uint)uVar23);
    if (CARRY8(uVar21,uVar23)) {
      uVar19 = uVar19 + 1;
    }
    local_40.lo = uVar21 + uVar23;
    local_40.hi = uVar19 | local_40.hi;
  }
LAB_14001a980:
  return *pcVar15;
}

