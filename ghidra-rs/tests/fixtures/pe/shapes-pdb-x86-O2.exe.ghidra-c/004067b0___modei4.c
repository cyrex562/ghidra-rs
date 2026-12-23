
byte __cdecl __modei4(uchar *param_1,uchar *param_2,uchar *param_3,uint param_4)

{
  short sVar1;
  longlong lVar2;
  ushort uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  byte bVar7;
  int iVar8;
  uchar *puVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint *puVar14;
  int iVar15;
  int iVar16;
  int iVar17;
  bool bVar18;
  byte bVar19;
  ulong64 uVar20;
  uint auStackY_404c [2049];
  uint local_2048 [2049];
  int local_44;
  uint local_40;
  uint *local_3c;
  int local_38;
  uint *local_34;
  uint local_30;
  uint local_2c;
  int local_28;
  undefined4 local_24;
  int iVar21;
  
  ___chkstk();
  if (param_4 == 0) {
    uVar4 = 1;
  }
  else {
    uVar3 = (short)((param_4 + 7 & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar3 != 0) {
      for (; uVar3 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    bVar19 = 0x1f;
    if (uVar3 != 0) {
      bVar19 = (byte)sVar1;
    }
    uVar10 = 1 << (0x10 - (bVar19 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar4 = 8;
    if (uVar10 < 8) {
      uVar4 = uVar10;
    }
  }
  uVar10 = -uVar4 & ((ushort)(((short)((param_4 & 0xffff) >> 3) + 1) - (ushort)((param_4 & 7) == 0))
                    - 1) + uVar4;
  uVar4 = uVar10 & 0xffff;
  local_2c = uVar4 >> 2;
  local_44 = *(int *)(param_2 + local_2c * 4 + -4);
  iVar15 = *(int *)(param_3 + local_2c * 4 + -4);
  if ((local_44 < 0) && ((short)uVar10 != 0)) {
    uVar5 = 1;
    uVar10 = local_2c;
    puVar14 = (uint *)param_2;
    do {
      uVar13 = uVar5 + ~*puVar14;
      uVar5 = (uint)CARRY4(uVar5,~*puVar14);
      *puVar14 = uVar13;
      puVar14 = puVar14 + 1;
      uVar10 = uVar10 - 1;
    } while (uVar10 != 0);
  }
  if (iVar15 < 0 && uVar4 != 0) {
    uVar5 = 1;
    uVar10 = local_2c;
    puVar14 = (uint *)param_3;
    do {
      uVar13 = uVar5 + ~*puVar14;
      uVar5 = (uint)CARRY4(uVar5,~*puVar14);
      *puVar14 = uVar13;
      puVar14 = puVar14 + 1;
      uVar10 = uVar10 - 1;
    } while (uVar10 != 0);
  }
  else if (uVar4 == 0) goto LAB_004068de;
  uVar10 = uVar4;
  puVar9 = param_1;
  do {
    puVar9[0] = '\0';
    puVar9[1] = '\0';
    puVar9[2] = '\0';
    puVar9[3] = '\0';
    puVar9 = puVar9 + 4;
    uVar10 = uVar10 - 4;
  } while (uVar10 != 0);
LAB_004068de:
  uVar10 = *(uint *)(param_2 + local_2c * 4 + -4);
  local_30 = local_2c - 1;
  uVar5 = local_30;
  if (uVar10 == 0) {
    do {
      uVar13 = 0;
      if (uVar5 == 0) goto LAB_0040694c;
      uVar10 = *(uint *)(param_2 + uVar5 * 4 + -4);
      uVar5 = uVar5 - 1;
    } while (uVar10 == 0);
  }
  uVar13 = *(uint *)(param_3 + local_2c * 4 + -4);
  while (uVar13 == 0) {
    iVar15 = local_30 * 4;
    local_30 = local_30 - 1;
    uVar13 = *(uint *)(param_3 + iVar15 + -4);
  }
  local_28 = uVar5 - local_30;
  if (uVar5 < local_30) {
    if (uVar4 != 0) {
      uVar13 = 0;
      do {
        param_1[uVar13] = param_2[uVar13];
        uVar13 = uVar13 + 1;
      } while (uVar13 < uVar4);
    }
LAB_0040694c:
    bVar19 = (byte)uVar13;
  }
  else {
    iVar15 = 0x1f;
    if (uVar13 != 0) {
      for (; uVar13 >> iVar15 == 0; iVar15 = iVar15 + -1) {
      }
    }
    bVar7 = (byte)iVar15 ^ 0x1f;
    bVar19 = (char)((' ' - bVar7) * '\x04') >> 2;
    iVar15 = (uint)bVar19 << 0x18;
    if (local_30 != 0) {
      uVar4 = *(uint *)(param_3 + local_30 * 4);
      uVar13 = local_30;
      do {
        uVar11 = uVar4 << (bVar7 & 0x1f);
        uVar4 = *(uint *)(param_3 + uVar13 * 4 + -4);
        uVar6 = uVar4 >> (bVar19 & 0x1f);
        if (iVar15 < 0) {
          uVar6 = 0;
        }
        auStackY_404c[uVar13 + 1] = uVar6 | uVar11;
        uVar13 = uVar13 - 1;
      } while (uVar13 != 0);
    }
    uVar4 = uVar10 >> (bVar19 & 0x1f);
    auStackY_404c[1] = *(int *)param_3 << (bVar7 & 0x1f);
    if (iVar15 < 0) {
      uVar4 = 0;
    }
    local_2048[uVar5 + 1] = uVar4;
    if (uVar5 != 0) {
      uVar4 = uVar5;
      do {
        uVar13 = *(uint *)(param_2 + uVar4 * 4 + -4);
        uVar6 = uVar13 >> (bVar19 & 0x1f);
        if (iVar15 < 0) {
          uVar6 = 0;
        }
        local_2048[uVar4] = uVar6 | uVar10 << (bVar7 & 0x1f);
        uVar4 = uVar4 - 1;
        uVar10 = uVar13;
      } while (uVar4 != 0);
    }
    local_2048[0] = *(int *)param_2 << (bVar7 & 0x1f);
    local_40 = auStackY_404c[local_30 + 1];
    local_34 = local_2048 + local_30;
    local_3c = local_2048 + (uVar5 - local_30);
    local_38 = local_30 + 1;
    do {
      uVar5 = local_40;
      uVar4 = local_34[local_28];
      uVar10 = local_34[local_28 + 1];
      iVar21 = 0;
      local_24 = 0x406a9c;
      uVar13 = uVar4;
      uVar20 = __udivdi3(CONCAT44(uVar10,uVar4),(ulonglong)local_40);
      iVar17 = (int)(uVar20 >> 0x20);
      uVar11 = (uint)uVar20;
      lVar2 = (uVar20 & 0xffffffff) * (ulonglong)uVar5;
      uVar6 = (uint)lVar2;
      uVar12 = uVar4 - uVar6;
      iVar15 = (uVar10 - ((int)((ulonglong)lVar2 >> 0x20) + iVar17 * uVar5)) - (uint)(uVar4 < uVar6)
      ;
      if (local_30 == 0) {
        do {
          iVar8 = 0;
          if (iVar17 == 0) break;
          bVar18 = uVar11 != 0;
          uVar11 = uVar11 - 1;
          iVar17 = iVar17 + -1 + (uint)bVar18;
          bVar18 = CARRY4(uVar12,uVar5);
          uVar12 = uVar12 + uVar5;
          iVar16 = iVar15 + (uint)bVar18;
          iVar15 = 0;
          iVar8 = iVar17;
        } while (iVar16 == 0);
      }
      else {
        do {
          if ((iVar17 == 0) &&
             (uVar4 = (uint)((ulonglong)uVar11 * (ulonglong)auStackY_404c[local_30] >> 0x20),
             uVar5 = local_40,
             uVar4 <= uVar12 &&
             (uint)(local_34[local_28 + -1] <
                   (uint)((ulonglong)uVar11 * (ulonglong)auStackY_404c[local_30])) <= uVar12 - uVar4
             )) {
            iVar8 = 0;
            break;
          }
          bVar18 = uVar11 != 0;
          uVar11 = uVar11 - 1;
          iVar17 = iVar17 + -1 + (uint)bVar18;
          bVar18 = CARRY4(uVar12,uVar5);
          uVar12 = uVar12 + uVar5;
          iVar16 = iVar15 + (uint)bVar18;
          iVar15 = 0;
          iVar8 = iVar17;
        } while (iVar16 == 0);
      }
      uVar4 = 0;
      iVar15 = 0;
      iVar17 = 0;
      do {
        lVar2 = (ulonglong)uVar11 * (ulonglong)auStackY_404c[iVar17 + 1];
        uVar5 = (uint)lVar2;
        uVar12 = (int)((ulonglong)lVar2 >> 0x20) + iVar8 * auStackY_404c[iVar17 + 1];
        uVar6 = uVar5 + uVar4;
        puVar14 = local_3c + iVar17;
        uVar10 = *puVar14;
        *puVar14 = *puVar14 - uVar6;
        uVar10 = -(uint)(uVar10 < uVar6) - (iVar15 + (uint)CARRY4(uVar5,uVar4));
        uVar4 = uVar12 - uVar10;
        iVar15 = -(uint)(uVar12 < uVar10) - ((int)uVar10 >> 0x1f);
        iVar17 = iVar17 + 1;
      } while (local_38 != iVar17);
      puVar14 = local_34 + local_28 + 1;
      uVar10 = *puVar14;
      *puVar14 = *puVar14 - uVar4;
      if ((int)(-(uint)(uVar10 < uVar4) - iVar15) < 0) {
        uVar4 = 0;
        iVar15 = 0;
        do {
          uVar10 = local_3c[iVar15];
          uVar6 = uVar4 + local_3c[iVar15];
          uVar5 = auStackY_404c[iVar15 + 1];
          local_3c[iVar15] = uVar6 + auStackY_404c[iVar15 + 1];
          uVar4 = (uint)CARRY4(uVar4,uVar10) + (uint)CARRY4(uVar6,uVar5);
          iVar15 = iVar15 + 1;
        } while (local_38 != iVar15);
        local_34[local_28 + 1] = local_34[local_28 + 1] + uVar4;
      }
      local_3c = local_3c + -1;
      bVar18 = local_28 != 0;
      local_28 = local_28 + -1;
    } while (bVar18);
    bVar19 = (byte)uVar13;
    iVar15 = 0;
    do {
      uVar4 = local_2048[iVar15 + 1];
      uVar10 = uVar4 << (bVar19 & 0x1f);
      if (iVar21 < 0) {
        uVar10 = 0;
      }
      *(uint *)(param_1 + iVar15 * 4) = uVar10 | local_2048[0] >> ((byte)local_24 & 0x1f);
      iVar15 = iVar15 + 1;
      local_2048[0] = uVar4;
    } while (local_38 != iVar15);
    *(uint *)(param_1 + local_30 * 4) = local_2048[local_30] >> ((byte)local_24 & 0x1f);
  }
  if (local_44 < 0) {
    uVar4 = 1;
    do {
      bVar19 = CARRY4(uVar4,~*(uint *)param_1);
      uVar10 = uVar4 + ~*(uint *)param_1;
      uVar4 = (uint)bVar19;
      *(uint *)param_1 = uVar10;
      param_1 = (uchar *)((int)param_1 + 4);
      local_2c = local_2c - 1;
    } while (local_2c != 0);
  }
  return bVar19;
}

