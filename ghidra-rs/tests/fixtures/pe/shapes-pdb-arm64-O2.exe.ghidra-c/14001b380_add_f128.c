
undefined1 add_f128(longdouble *param_1,longdouble *param_2,longdouble *param_3)

{
  int iVar1;
  uint uVar2;
  ulonglong uVar3;
  bool bVar4;
  ulonglong uVar5;
  int iVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  uint uVar16;
  ulonglong uVar17;
  ulonglong local_70;
  ulonglong uStack_68;
  ulonglong local_60;
  ulonglong uStack_58;
  undefined8 local_50;
  ulonglong uStack_48;
  undefined8 local_40;
  ulonglong uStack_38;
  ulonglong local_30;
  ulonglong uStack_28;
  longlong local_20;
  ulonglong uStack_18;
  
  local_70 = *(ulonglong *)param_2;
  uVar12 = *(ulonglong *)((longlong)param_2 + 8);
  local_60 = *(ulonglong *)param_3;
  uVar10 = *(ulonglong *)((longlong)param_3 + 8);
  uVar7 = uVar12 & 0x7fffffffffffffff;
  uVar9 = uVar10 & 0x7fffffffffffffff;
  if ((uVar7 + 0x8001000000000000 < 0x8001000000000001 &&
       !CARRY8(uVar7 - 1,(ulonglong)(local_70 != 0))) ||
     (uVar9 + 0x8001000000000000 < 0x8001000000000001 &&
      !CARRY8(uVar9 - 1,(ulonglong)(local_60 != 0)))) {
    if (0x7fff000000000000 < uVar7 || CARRY8(uVar7 + 0x8000ffffffffffff,(ulonglong)(local_70 != 0)))
    {
      uStack_68 = uVar12 | 0x800000000000;
      param_3 = (longdouble *)&local_70;
      goto LAB_14001b6ec;
    }
    if (0x7fff000000000000 < uVar9 || CARRY8(uVar9 + 0x8000ffffffffffff,(ulonglong)(local_60 != 0)))
    {
      param_3 = (longdouble *)&local_60;
      uStack_58 = uVar10 | 0x800000000000;
      goto LAB_14001b6ec;
    }
    if (local_70 == 0 && uVar7 == 0x7fff000000000000) {
      param_3 = (longdouble *)&DAT_140026908;
      if (local_60 != local_70 || (uVar10 ^ uVar12) != 0x8000000000000000) {
        param_3 = param_2;
      }
      goto LAB_14001b6ec;
    }
    if (local_60 == 0 && uVar9 == 0x7fff000000000000) goto LAB_14001b6ec;
    if (local_70 == 0 && uVar7 == 0) {
      if (local_60 == 0 && uVar9 == 0) {
        param_3 = (longdouble *)&local_50;
        local_50 = 0;
        uStack_48 = uVar10 & uVar12;
      }
      goto LAB_14001b6ec;
    }
    param_3 = param_2;
    if (local_60 == 0 && uVar9 == 0) goto LAB_14001b6ec;
  }
  uVar9 = ~uVar9;
  bVar4 = CARRY8(uVar7 + uVar9,(ulonglong)(local_60 <= local_70));
  uVar13 = local_70;
  uVar14 = uVar12;
  uVar3 = uVar10;
  if (CARRY8(uVar7,uVar9) || bVar4) {
    uVar13 = local_60;
    uVar14 = uVar10;
    uVar3 = uVar12;
  }
  uVar8 = uVar3 >> 0x30 & 0x7fff;
  uVar16 = (ushort)(uVar14 >> 0x30) & 0x7fff;
  if (CARRY8(uVar7,uVar9) || bVar4) {
    local_60 = local_70;
  }
  uVar9 = uVar3 & 0xffffffffffff;
  if ((int)uVar8 == 0) {
    iVar6 = (int)LZCOUNT(uVar9);
    if (uVar9 == 0) {
      iVar6 = (int)LZCOUNT(local_60) + 0x40;
    }
    uVar17 = local_60 >> 1;
    uVar2 = iVar6 - 0xf;
    uVar7 = local_60 << ((ulonglong)uVar2 & 0x3f);
    uVar15 = uVar9 << ((ulonglong)uVar2 & 0x3f);
    bVar4 = (uVar2 & 0x40) == 0;
    local_60 = 0;
    if (bVar4) {
      local_60 = uVar7;
    }
    uVar8 = (ulonglong)(1 - (uVar2 & 0xff));
    uVar9 = uVar7;
    if (bVar4) {
      uVar9 = uVar15 | uVar17 >> ((ulonglong)~uVar2 & 0x3f);
    }
  }
  uVar7 = uVar14 & 0xffffffffffff;
  if ((uVar14 & 0x7fff000000000000) == 0) {
    uVar14 = uVar14 & 0xffffffffffff;
    iVar6 = (int)LZCOUNT(uVar14);
    if (uVar14 == 0) {
      iVar6 = (int)LZCOUNT(uVar13) + 0x40;
    }
    uVar15 = uVar13 >> 1;
    uVar2 = iVar6 - 0xf;
    uVar7 = uVar13 << ((ulonglong)uVar2 & 0x3f);
    bVar4 = (uVar2 & 0x40) == 0;
    uVar13 = 0;
    if (bVar4) {
      uVar13 = uVar7;
    }
    uVar16 = 1 - (uVar2 & 0xff);
    if (bVar4) {
      uVar7 = uVar14 << ((ulonglong)uVar2 & 0x3f) | uVar15 >> ((ulonglong)~uVar2 & 0x3f);
    }
  }
  uVar14 = local_60 >> 0x3d | uVar9 << 3;
  uVar15 = uVar13 << 3;
  iVar6 = (int)uVar8;
  uVar16 = iVar6 - uVar16;
  uVar9 = uVar13 >> 0x3d | uVar7 << 3 | 0x8000000000000;
  if (uVar16 == 0) {
LAB_14001b474:
    if (-1 < (longlong)(uVar10 ^ uVar12)) goto LAB_14001b484;
LAB_14001b5a0:
    uVar14 = uVar14 | 0x8000000000000;
    local_60 = local_60 * 8;
    uVar12 = local_60 - uVar15;
    uVar10 = uVar14 - (uVar9 + (local_60 < uVar15));
    if (uVar14 == uVar9 && local_60 == uVar15) {
      param_3 = (longdouble *)&DAT_1400267d8;
      goto LAB_14001b6ec;
    }
    if ((uVar10 & 0xfff8000000000000) != 0) goto LAB_14001b640;
    iVar1 = (int)LZCOUNT(uVar10);
    if (uVar10 == 0) {
      iVar1 = (int)LZCOUNT(uVar12) + 0x40;
    }
    uVar13 = uVar12 >> 1;
    uVar16 = iVar1 - 0xc;
    uVar7 = uVar12 << ((ulonglong)uVar16 & 0x3f);
    uVar9 = uVar10 << ((ulonglong)uVar16 & 0x3f);
    bVar4 = (uVar16 & 0x40) == 0;
    uVar8 = (ulonglong)(iVar6 - uVar16);
    uVar12 = 0;
    if (bVar4) {
      uVar12 = uVar7;
    }
    uVar10 = uVar7;
    if (bVar4) {
      uVar10 = uVar9 | uVar13 >> ((ulonglong)~uVar16 & 0x3f);
    }
  }
  else {
    if (uVar16 < 0x80) {
      uVar11 = (ulonglong)(-uVar16 & 0x7f);
      uVar5 = uVar15 << (uVar11 & 0x3f);
      uVar7 = uVar5;
      uVar17 = 0;
      if ((-uVar16 & 0x40) == 0) {
        uVar7 = uVar9 << (uVar11 & 0x3f) |
                ((uVar13 & 0x1fffffffffffffff) << 2) >> ((ulonglong)(uVar16 - 1) & 0x3f);
        uVar17 = uVar5;
      }
      uVar5 = uVar9 >> ((ulonglong)uVar16 & 0x3f);
      bVar4 = (uVar16 & 0x40) == 0;
      uVar13 = uVar5;
      if (bVar4) {
        uVar13 = (uVar9 << 1) << ((ulonglong)~uVar16 & 0x3f) | uVar15 >> ((ulonglong)uVar16 & 0x3f);
      }
      uVar9 = 0;
      if (bVar4) {
        uVar9 = uVar5;
      }
      uVar15 = uVar13 | (uVar17 != 0 || uVar7 != 0);
      goto LAB_14001b474;
    }
    uVar9 = 0;
    uVar15 = 1;
    if ((longlong)(uVar10 ^ uVar12) < 0) goto LAB_14001b5a0;
LAB_14001b484:
    uVar12 = uVar15 + local_60 * 8;
    uVar10 = uVar9 + (uVar14 | 0x8000000000000) + (ulonglong)CARRY8(uVar15,local_60 * 8);
    if ((uVar10 >> 0x34 & 1) != 0) {
      uVar9 = uVar10 << 0x3f;
      uVar10 = uVar10 >> 1;
      uVar8 = (ulonglong)(iVar6 + 1);
      uVar12 = uVar12 >> 1 | uVar9 | uVar15 & 1;
    }
LAB_14001b640:
    if (0x7ffe < (int)uVar8) {
      local_40 = 0;
      uStack_38 = uVar3 & 0x8000000000000000 | 0x7fff000000000000;
      param_3 = (longdouble *)&local_40;
      goto LAB_14001b6ec;
    }
  }
  iVar6 = (int)uVar8;
  if (iVar6 < 1) {
    uVar16 = 4 - iVar6;
    uVar7 = uVar10 >> ((ulonglong)uVar16 & 0x3f);
    local_30 = uVar7;
    uVar9 = 0;
    if ((uVar16 & 0x40) == 0) {
      local_30 = (uVar10 << 1) << ((ulonglong)(iVar6 - 5) & 0x3f) |
                 uVar12 >> ((ulonglong)uVar16 & 0x3f);
      uVar9 = uVar7;
    }
    uStack_28 = uVar9 | uVar3 & 0x8000000000000000;
    param_3 = (longdouble *)&local_30;
  }
  else {
    uVar7 = uVar12 >> 3 | uVar10 << 0x3d;
    uVar13 = (ulonglong)(4 < (uVar12 & 7));
    uVar9 = uVar7 + uVar13;
    uStack_18 = uVar10 >> 3 & 0xffffffffffff | uVar8 << 0x30 | uVar3 & 0x8000000000000000;
    uVar12 = (ulonglong)((uint)((uVar12 & 7) == 4) & (uint)uVar9);
    if (CARRY8(uVar7,uVar13)) {
      uStack_18 = uStack_18 + 1;
    }
    if (CARRY8(uVar9,uVar12)) {
      uStack_18 = uStack_18 + 1;
    }
    local_20 = uVar9 + uVar12;
    param_3 = (longdouble *)&local_20;
  }
LAB_14001b6ec:
  uVar12 = *(ulonglong *)param_3;
  *(ulonglong *)((longlong)param_1 + 8) = *(ulonglong *)((longlong)param_3 + 8);
  *(ulonglong *)param_1 = uVar12;
  return (char)param_1;
}

