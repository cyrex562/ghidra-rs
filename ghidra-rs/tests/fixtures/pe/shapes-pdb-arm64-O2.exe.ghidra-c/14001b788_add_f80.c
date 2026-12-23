
undefined1 add_f80(float10 *param_1,float10 *param_2,float10 *param_3)

{
  int iVar1;
  ushort uVar2;
  uint uVar3;
  ulonglong uVar4;
  bool bVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  uint uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  uint uVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  ulonglong local_70;
  ushort local_68;
  ulonglong local_60;
  ushort local_58;
  undefined8 local_50;
  ushort local_48;
  undefined8 local_40;
  ushort local_38;
  ulonglong local_30;
  ushort local_28;
  ulonglong local_20;
  ushort local_18;
  
  uVar9 = *(ulonglong *)param_2;
  local_68 = *(ushort *)((longlong)param_2 + 8);
  uVar10 = *(ulonglong *)param_3;
  uVar7 = (ulonglong)local_68 & 0x7fff;
  local_58 = *(ushort *)((longlong)param_3 + 8);
  uVar16 = (uVar7 - 0x8000) + (ulonglong)(0x7fffffffffffffff < uVar9) & 0xffff;
  uVar11 = (ulonglong)local_58 & 0x7fff;
  if ((uVar16 < 0x8001 &&
       !CARRY8(uVar16 - 0x8001,(ulonglong)(0x8000000000000000 < uVar9 + 0x8000000000000000))) ||
     (uVar16 = (uVar11 - 0x8000) + (ulonglong)(0x7fffffffffffffff < uVar10) & 0xffff,
     uVar16 < 0x8001 &&
     !CARRY8(uVar16 - 0x8001,(ulonglong)(0x8000000000000000 < uVar10 + 0x8000000000000000)))) {
    if (0x7fff < uVar7 || CARRY8(uVar7 - 0x8000,(ulonglong)(0x8000000000000000 < uVar9))) {
      local_70 = uVar9 | 0x4000000000000000;
      param_3 = (float10 *)&local_70;
      goto LAB_14001bb20;
    }
    if (0x7fff < uVar11 || CARRY8(uVar11 - 0x8000,(ulonglong)(0x8000000000000000 < uVar10))) {
      param_3 = (float10 *)&local_60;
      local_60 = uVar10 | 0x4000000000000000;
      goto LAB_14001bb20;
    }
    if (uVar7 == 0x7fff && uVar9 == 0x8000000000000000) {
      param_3 = (float10 *)&DAT_14002c340;
      if (uVar10 != uVar9 || (local_58 ^ local_68) != 0x8000) {
        param_3 = param_2;
      }
      goto LAB_14001bb20;
    }
    if (uVar11 == 0x7fff && uVar10 == 0x8000000000000000) goto LAB_14001bb20;
    if (uVar9 == 0 && (local_68 & 0x7fff) == 0) {
      if (uVar10 == 0 && (local_58 & 0x7fff) == 0) {
        local_50 = 0;
        param_3 = (float10 *)&local_50;
        local_48 = local_58 & local_68;
      }
      goto LAB_14001bb20;
    }
    param_3 = param_2;
    if (uVar10 == 0 && (local_58 & 0x7fff) == 0) goto LAB_14001bb20;
  }
  uVar11 = ~uVar11;
  bVar5 = CARRY8(uVar7 + uVar11,(ulonglong)(uVar10 <= uVar9));
  uVar2 = local_68;
  uVar16 = (ulonglong)local_58;
  if (CARRY8(uVar7,uVar11) || bVar5) {
    uVar2 = local_58;
    uVar16 = (ulonglong)local_68;
  }
  uVar15 = uVar10;
  if (CARRY8(uVar7,uVar11) || bVar5) {
    uVar15 = uVar9;
    uVar9 = uVar10;
  }
  uVar8 = (uint)uVar16 & 0x7fff;
  uVar13 = uVar2 & 0x7fff;
  if ((uVar16 & 0x7fff) == 0) {
    uVar7 = LZCOUNT(uVar15);
    uVar10 = uVar15 << (uVar7 & 0x3f);
    bVar5 = (uVar7 & 0x40) == 0;
    uVar8 = 1 - (uint)uVar7;
    uVar11 = uVar10;
    if (bVar5) {
      uVar11 = (uVar15 >> 1) >> ((ulonglong)~(uint)uVar7 & 0x3f);
    }
    uVar15 = 0;
    if (bVar5) {
      uVar15 = uVar10;
    }
    if ((uVar2 & 0x7fff) == 0) goto LAB_14001b8a0;
LAB_14001b820:
    uVar7 = 0;
  }
  else {
    uVar11 = 0;
    if ((uVar2 & 0x7fff) != 0) goto LAB_14001b820;
LAB_14001b8a0:
    uVar12 = LZCOUNT(uVar9);
    uVar10 = uVar9 << (uVar12 & 0x3f);
    bVar5 = (uVar12 & 0x40) == 0;
    uVar13 = 1 - (uint)uVar12;
    uVar7 = uVar10;
    if (bVar5) {
      uVar7 = (uVar9 >> 1) >> ((ulonglong)~(uint)uVar12 & 0x3f);
    }
    uVar9 = 0;
    if (bVar5) {
      uVar9 = uVar10;
    }
  }
  uVar10 = uVar15 >> 0x3d | uVar11 << 3;
  uVar12 = uVar9 << 3;
  uVar13 = uVar8 - uVar13;
  uVar11 = uVar9 >> 0x3d | uVar7 << 3 | 4;
  if (uVar13 == 0) {
LAB_14001b958:
    if (-1 < (short)(local_58 ^ local_68)) goto LAB_14001b964;
LAB_14001b99c:
    uVar15 = uVar15 * 8;
    uVar10 = uVar10 | 4;
    uVar9 = uVar15 - uVar12;
    uVar7 = uVar10 - (uVar11 + (uVar15 < uVar12));
    if (uVar15 == uVar12 && (((uint)uVar10 ^ (uint)uVar11) & 0xffff) == 0) {
      param_3 = (float10 *)&DAT_1400267e8;
      goto LAB_14001bb20;
    }
    if (3 < (uVar7 & 0xffff)) goto LAB_14001ba5c;
    uVar11 = uVar9 >> 0x10 | uVar7 << 0x30;
    uVar10 = uVar9 >> 1;
    iVar1 = (int)LZCOUNT(uVar11);
    if (uVar11 == 0) {
      iVar1 = (int)LZCOUNT(uVar9 << 0x30) + 0x40;
    }
    uVar13 = iVar1 - 0xd;
    uVar15 = uVar9 << ((ulonglong)uVar13 & 0x3f);
    uVar11 = uVar7 << ((ulonglong)uVar13 & 0x3f);
    bVar5 = (uVar13 & 0x40) == 0;
    uVar8 = uVar8 - uVar13;
    uVar9 = 0;
    if (bVar5) {
      uVar9 = uVar15;
    }
    uVar7 = uVar15;
    if (bVar5) {
      uVar7 = uVar11 | uVar10 >> ((ulonglong)~uVar13 & 0x3f);
    }
  }
  else {
    if (uVar13 < 0x50) {
      uVar3 = 0x50 - uVar13;
      uVar6 = uVar12 << ((ulonglong)uVar3 & 0x3f);
      uVar14 = uVar9 >> 0x3d | uVar7 << 3 & 0xffff | 4;
      uVar7 = uVar6;
      uVar4 = 0;
      if ((uVar3 & 0x40) == 0) {
        uVar7 = uVar11 << ((ulonglong)uVar3 & 0x3f) |
                ((uVar9 & 0x1fffffffffffffff) << 2) >> ((ulonglong)(uVar13 - 0x51) & 0x3f);
        uVar4 = uVar6;
      }
      uVar6 = uVar14 >> ((ulonglong)uVar13 & 0x3f);
      bVar5 = (uVar13 & 0x40) == 0;
      uVar9 = uVar6;
      if (bVar5) {
        uVar9 = (uVar14 << 1) << ((ulonglong)~uVar13 & 0x3f) | uVar12 >> ((ulonglong)uVar13 & 0x3f);
      }
      uVar11 = 0;
      if (bVar5) {
        uVar11 = uVar6;
      }
      uVar12 = uVar9 | (uVar4 != 0 || (uVar7 & 0xffff) != 0);
      goto LAB_14001b958;
    }
    uVar11 = 0;
    uVar12 = 1;
    if ((short)(local_58 ^ local_68) < 0) goto LAB_14001b99c;
LAB_14001b964:
    uVar9 = uVar12 + uVar15 * 8;
    uVar7 = uVar11 + (uVar10 | 4) + (ulonglong)CARRY8(uVar12,uVar15 * 8);
    if (((uint)uVar7 >> 3 & 1) != 0) {
      uVar11 = uVar7 << 0x3f;
      uVar7 = uVar7 >> 1 & 0x7fff;
      uVar8 = uVar8 + 1;
      uVar9 = uVar9 >> 1 | uVar11 | uVar12 & 1;
    }
LAB_14001ba5c:
    if (0x7ffe < (int)uVar8) {
      local_40 = 0x8000000000000000;
      local_38 = (ushort)uVar16 | 0x7fff;
      param_3 = (float10 *)&local_40;
      goto LAB_14001bb20;
    }
  }
  local_18 = (ushort)uVar16 & 0x8000;
  if ((int)uVar8 < 1) {
    uVar13 = 4 - uVar8;
    uVar10 = (uVar7 & 0xffff) >> ((ulonglong)uVar13 & 0x3f);
    local_30 = uVar10;
    uVar11 = 0;
    if ((uVar13 & 0x40) == 0) {
      local_30 = ((uVar7 & 0xffff) << 1) << ((ulonglong)(uVar8 - 5) & 0x3f) |
                 uVar9 >> ((ulonglong)uVar13 & 0x3f);
      uVar11 = uVar10;
    }
    local_28 = (ushort)uVar11 | local_18;
    param_3 = (float10 *)&local_30;
  }
  else {
    uVar7 = uVar9 >> 3 | uVar7 << 0x3d;
    local_18 = (ushort)uVar8 | local_18;
    uVar10 = (ulonglong)(4 < (uVar9 & 7));
    uVar11 = uVar7 + uVar10;
    uVar9 = (ulonglong)((uint)((uVar9 & 7) == 4) & (uint)uVar11);
    if (CARRY8(uVar7,uVar10)) {
      local_18 = local_18 + 1;
    }
    if (CARRY8(uVar11,uVar9)) {
      local_18 = local_18 + 1;
    }
    local_20 = uVar11 + uVar9 | 0x8000000000000000;
    param_3 = (float10 *)&local_20;
  }
LAB_14001bb20:
  uVar9 = *(ulonglong *)param_3;
  *(ulonglong *)((longlong)param_1 + 8) = *(ulonglong *)((longlong)param_3 + 8);
  *(ulonglong *)param_1 = uVar9;
  return (char)param_1;
}

