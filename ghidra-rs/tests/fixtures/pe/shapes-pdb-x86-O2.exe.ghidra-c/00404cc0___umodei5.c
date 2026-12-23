
undefined1 __cdecl
__umodei5(uchar *param_1,uchar *param_2,uchar *param_3,uchar *param_4,uint param_5)

{
  uint *puVar1;
  short sVar2;
  longlong lVar3;
  ushort uVar4;
  byte bVar5;
  uint uVar6;
  uchar *puVar7;
  uint uVar8;
  byte bVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  int iVar14;
  int iVar15;
  bool bVar16;
  ulonglong uVar17;
  uint auStackY_4044 [2049];
  uint local_2040 [2049];
  uint local_3c;
  uint *local_38;
  int local_34;
  uint *local_30;
  int local_2c;
  uint local_28;
  undefined4 local_24;
  int iVar18;
  
  ___chkstk();
  if (param_5 == 0) {
    uVar6 = 1;
  }
  else {
    uVar4 = (short)((param_5 + 7 & 0x1fff8) >> 3) - 1;
    sVar2 = 0xf;
    if (uVar4 != 0) {
      for (; uVar4 >> sVar2 == 0; sVar2 = sVar2 + -1) {
      }
    }
    bVar5 = 0x1f;
    if (uVar4 != 0) {
      bVar5 = (byte)sVar2;
    }
    uVar12 = 1 << (0x10 - (bVar5 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar6 = 8;
    if (uVar12 < 8) {
      uVar6 = uVar12;
    }
  }
  uVar6 = -uVar6 & ((ushort)(((short)((param_5 & 0xffff) >> 3) + 1) - (ushort)((param_5 & 7) == 0))
                   - 1) + uVar6;
  uVar12 = uVar6 & 0xffff;
  uVar10 = uVar12 >> 2;
  if ((short)uVar6 != 0) {
    uVar6 = uVar12;
    puVar7 = param_1;
    do {
      puVar7[0] = '\0';
      puVar7[1] = '\0';
      puVar7[2] = '\0';
      puVar7[3] = '\0';
      puVar7 = puVar7 + 4;
      uVar6 = uVar6 - 4;
    } while (uVar6 != 0);
  }
  uVar8 = *(uint *)(param_2 + uVar10 * 4 + -4);
  uVar6 = uVar10 - 1;
  uVar13 = uVar6;
  if (uVar8 == 0) {
    do {
      if (uVar13 == 0) goto LAB_00405124;
      uVar8 = *(uint *)(param_2 + uVar13 * 4 + -4);
      uVar13 = uVar13 - 1;
    } while (uVar8 == 0);
  }
  uVar10 = *(uint *)(param_3 + uVar10 * 4 + -4);
  while (uVar10 == 0) {
    iVar14 = uVar6 * 4;
    uVar6 = uVar6 - 1;
    uVar10 = *(uint *)(param_3 + iVar14 + -4);
  }
  local_2c = uVar13 - uVar6;
  if (uVar13 < uVar6) {
    if (uVar12 != 0) {
      uVar6 = 0;
      do {
        param_1[uVar6] = param_2[uVar6];
        uVar6 = uVar6 + 1;
      } while (uVar6 < uVar12);
    }
  }
  else {
    iVar14 = 0x1f;
    if (uVar10 != 0) {
      for (; uVar10 >> iVar14 == 0; iVar14 = iVar14 + -1) {
      }
    }
    bVar5 = (byte)iVar14 ^ 0x1f;
    bVar9 = (char)((' ' - bVar5) * '\x04') >> 2;
    if (uVar6 != 0) {
      if ((char)bVar9 < '\0') {
        uVar12 = uVar6;
        do {
          auStackY_4044[uVar12 + 1] = *(int *)(param_3 + uVar12 * 4) << (bVar5 & 0x1f);
          uVar12 = uVar12 - 1;
        } while (uVar12 != 0);
      }
      else {
        uVar12 = *(uint *)(param_3 + uVar6 * 4);
        uVar10 = uVar6;
        do {
          uVar11 = uVar12 << (bVar5 & 0x1f);
          uVar12 = *(uint *)(param_3 + uVar10 * 4 + -4);
          auStackY_4044[uVar10 + 1] = uVar12 >> (bVar9 & 0x1f) | uVar11;
          uVar10 = uVar10 - 1;
        } while (uVar10 != 0);
      }
    }
    uVar12 = uVar8 >> (bVar9 & 0x1f);
    auStackY_4044[1] = *(int *)param_3 << (bVar5 & 0x1f);
    if ((int)((uint)bVar9 << 0x18) < 0) {
      uVar12 = 0;
    }
    local_2040[uVar13 + 1] = uVar12;
    if (uVar13 != 0) {
      if ((int)((uint)bVar9 << 0x18) < 0) {
        uVar12 = uVar13;
        do {
          local_2040[uVar12] = *(int *)(param_2 + uVar12 * 4) << (bVar5 & 0x1f);
          uVar12 = uVar12 - 1;
        } while (uVar12 != 0);
      }
      else {
        uVar12 = uVar13;
        do {
          uVar10 = *(uint *)(param_2 + uVar12 * 4 + -4);
          local_2040[uVar12] = uVar10 >> (bVar9 & 0x1f) | uVar8 << (bVar5 & 0x1f);
          uVar12 = uVar12 - 1;
          uVar8 = uVar10;
        } while (uVar12 != 0);
      }
    }
    local_3c = auStackY_4044[uVar6 + 1];
    local_2040[0] = *(int *)param_2 << (bVar5 & 0x1f);
    local_30 = local_2040 + uVar6;
    local_34 = uVar6 + 1;
    local_38 = local_2040 + (uVar13 - uVar6);
    local_28 = uVar6;
    do {
      uVar10 = local_3c;
      uVar6 = local_30[local_2c];
      uVar12 = local_30[local_2c + 1];
      iVar18 = 0;
      local_24 = 0x404f5c;
      uVar8 = uVar12;
      uVar17 = __udivdi3(CONCAT44(uVar12,uVar6),(ulonglong)local_3c);
      lVar3 = (uVar17 & 0xffffffff) * (ulonglong)uVar10;
      uVar13 = (uint)lVar3;
      uVar11 = uVar6 - uVar13;
      iVar14 = (uVar12 - ((int)((ulonglong)lVar3 >> 0x20) + (int)(uVar17 >> 0x20) * uVar10)) -
               (uint)(uVar6 < uVar13);
      if (local_28 == 0) {
        do {
          if ((int)(uVar17 >> 0x20) == 0) break;
          uVar17 = uVar17 - 1;
          bVar16 = CARRY4(uVar11,uVar10);
          uVar11 = uVar11 + uVar10;
          iVar15 = iVar14 + (uint)bVar16;
          iVar14 = 0;
        } while (iVar15 == 0);
      }
      else {
        do {
          if (((int)(uVar17 >> 0x20) == 0) &&
             (lVar3 = (uVar17 & 0xffffffff) * (ulonglong)auStackY_4044[local_28],
             uVar6 = (uint)((ulonglong)lVar3 >> 0x20), uVar10 = local_3c,
             uVar6 <= uVar11 && (uint)(local_30[local_2c + -1] < (uint)lVar3) <= uVar11 - uVar6))
          break;
          uVar17 = uVar17 - 1;
          bVar16 = CARRY4(uVar11,uVar10);
          uVar11 = uVar11 + uVar10;
          iVar15 = iVar14 + (uint)bVar16;
          iVar14 = 0;
        } while (iVar15 == 0);
      }
      uVar6 = 0;
      iVar14 = 0;
      iVar15 = 0;
      do {
        lVar3 = (uVar17 & 0xffffffff) * (ulonglong)auStackY_4044[iVar15 + 1];
        uVar10 = (uint)lVar3;
        uVar11 = (int)((ulonglong)lVar3 >> 0x20) + (int)(uVar17 >> 0x20) * auStackY_4044[iVar15 + 1]
        ;
        uVar13 = uVar10 + uVar6;
        puVar1 = local_38 + iVar15;
        uVar12 = *puVar1;
        *puVar1 = *puVar1 - uVar13;
        uVar12 = -(uint)(uVar12 < uVar13) - (iVar14 + (uint)CARRY4(uVar10,uVar6));
        uVar6 = uVar11 - uVar12;
        iVar14 = -(uint)(uVar11 < uVar12) - ((int)uVar12 >> 0x1f);
        iVar15 = iVar15 + 1;
      } while (local_34 != iVar15);
      puVar1 = local_30 + local_2c + 1;
      uVar12 = *puVar1;
      *puVar1 = *puVar1 - uVar6;
      bVar5 = (byte)uVar8;
      if ((int)(-(uint)(uVar12 < uVar6) - iVar14) < 0) {
        uVar6 = 0;
        iVar14 = 0;
        do {
          uVar12 = local_38[iVar14];
          uVar8 = uVar6 + local_38[iVar14];
          uVar10 = auStackY_4044[iVar14 + 1];
          local_38[iVar14] = uVar8 + auStackY_4044[iVar14 + 1];
          uVar6 = (uint)CARRY4(uVar6,uVar12) + (uint)CARRY4(uVar8,uVar10);
          iVar14 = iVar14 + 1;
        } while (local_34 != iVar14);
        local_30[local_2c + 1] = local_30[local_2c + 1] + uVar6;
      }
      local_38 = local_38 + -1;
      bVar16 = local_2c != 0;
      local_2c = local_2c + -1;
    } while (bVar16);
    if (iVar18 < 0) {
      iVar14 = 0;
      do {
        *(uint *)(param_1 + iVar14 * 4) = local_2040[iVar14] >> (bVar5 & 0x1f);
        iVar14 = iVar14 + 1;
      } while (local_34 != iVar14);
    }
    else {
      iVar14 = 0;
      do {
        uVar6 = local_2040[iVar14 + 1];
        *(uint *)(param_1 + iVar14 * 4) =
             uVar6 << ((byte)local_24 & 0x1f) | local_2040[0] >> (bVar5 & 0x1f);
        iVar14 = iVar14 + 1;
        local_2040[0] = uVar6;
      } while (local_34 != iVar14);
    }
    uVar6 = local_2040[local_28] >> (bVar5 & 0x1f);
    *(uint *)(param_1 + local_28 * 4) = uVar6;
  }
LAB_00405124:
  return (char)uVar6;
}

