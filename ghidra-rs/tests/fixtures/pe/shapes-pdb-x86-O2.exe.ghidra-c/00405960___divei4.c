
undefined1 __cdecl __divei4(uchar *param_1,uchar *param_2,uchar *param_3,uint param_4)

{
  short sVar1;
  longlong lVar2;
  byte bVar3;
  uint uVar4;
  byte bVar5;
  ushort uVar6;
  uint uVar7;
  uint *puVar8;
  uchar *puVar9;
  int iVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  int iVar15;
  uint uVar16;
  uint uVar17;
  bool bVar18;
  ulonglong uVar19;
  uint local_4044 [2048];
  uint auStackY_2044 [2049];
  uint local_40;
  uint local_3c;
  uint local_38;
  uint local_34;
  uint *local_30;
  uint *local_2c;
  uint local_28;
  int local_24;
  
  ___chkstk();
  if (param_4 == 0) {
    uVar11 = 1;
  }
  else {
    uVar6 = (short)((param_4 + 7 & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar6 != 0) {
      for (; uVar6 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    bVar3 = 0x1f;
    if (uVar6 != 0) {
      bVar3 = (byte)sVar1;
    }
    uVar14 = 1 << (0x10 - (bVar3 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar11 = 8;
    if (uVar14 < 8) {
      uVar11 = uVar14;
    }
  }
  uVar7 = -uVar11 & ((ushort)(((short)((param_4 & 0xffff) >> 3) + 1) - (ushort)((param_4 & 7) == 0))
                    - 1) + uVar11;
  uVar14 = uVar7 & 0xffff;
  uVar11 = uVar14 >> 2;
  local_3c = *(uint *)(param_2 + uVar11 * 4 + -4);
  local_38 = *(uint *)(param_3 + uVar11 * 4 + -4);
  if (((int)local_3c < 0) && ((short)uVar7 != 0)) {
    uVar12 = 1;
    puVar8 = (uint *)param_2;
    uVar7 = uVar11;
    do {
      uVar16 = uVar12 + ~*puVar8;
      uVar12 = (uint)CARRY4(uVar12,~*puVar8);
      *puVar8 = uVar16;
      puVar8 = puVar8 + 1;
      uVar7 = uVar7 - 1;
    } while (uVar7 != 0);
  }
  if ((int)local_38 < 0 && uVar14 != 0) {
    uVar12 = 1;
    puVar8 = (uint *)param_3;
    uVar7 = uVar11;
    do {
      uVar16 = uVar12 + ~*puVar8;
      uVar12 = (uint)CARRY4(uVar12,~*puVar8);
      *puVar8 = uVar16;
      puVar8 = puVar8 + 1;
      uVar7 = uVar7 - 1;
    } while (uVar7 != 0);
  }
  else if (uVar14 == 0) goto LAB_00405a5e;
  puVar9 = param_1;
  do {
    puVar9[0] = '\0';
    puVar9[1] = '\0';
    puVar9[2] = '\0';
    puVar9[3] = '\0';
    puVar9 = puVar9 + 4;
    uVar14 = uVar14 - 4;
  } while (uVar14 != 0);
LAB_00405a5e:
  uVar14 = *(uint *)(param_2 + uVar11 * 4 + -4);
  local_34 = uVar11 - 1;
  uVar7 = local_34;
  if (uVar14 == 0) {
    do {
      if (uVar7 == 0) goto LAB_00405aaf;
      uVar14 = *(uint *)(param_2 + uVar7 * 4 + -4);
      uVar7 = uVar7 - 1;
    } while (uVar14 == 0);
  }
  uVar12 = *(uint *)(param_3 + uVar11 * 4 + -4);
  while (uVar12 == 0) {
    iVar10 = local_34 * 4;
    local_34 = local_34 - 1;
    uVar12 = *(uint *)(param_3 + iVar10 + -4);
  }
  iVar10 = uVar7 - local_34;
  if (local_34 <= uVar7) {
    iVar15 = 0x1f;
    if (uVar12 != 0) {
      for (; uVar12 >> iVar15 == 0; iVar15 = iVar15 + -1) {
      }
    }
    bVar3 = (byte)iVar15 ^ 0x1f;
    bVar5 = (char)((' ' - bVar3) * '\x04') >> 2;
    if (local_34 != 0) {
      if ((char)bVar5 < '\0') {
        uVar11 = local_34;
        do {
          auStackY_2044[uVar11 + 1] = *(int *)(param_3 + uVar11 * 4) << (bVar3 & 0x1f);
          uVar11 = uVar11 - 1;
        } while (uVar11 != 0);
      }
      else {
        uVar11 = *(uint *)(param_3 + local_34 * 4);
        uVar12 = local_34;
        do {
          uVar16 = uVar11 << (bVar3 & 0x1f);
          uVar11 = *(uint *)(param_3 + uVar12 * 4 + -4);
          auStackY_2044[uVar12 + 1] = uVar11 >> (bVar5 & 0x1f) | uVar16;
          uVar12 = uVar12 - 1;
        } while (uVar12 != 0);
      }
    }
    auStackY_2044[1] = *(int *)param_3 << (bVar3 & 0x1f);
    uVar11 = uVar14 >> (bVar5 & 0x1f);
    if ((char)bVar5 < '\0') {
      uVar11 = 0;
    }
    local_4044[uVar7 + 1] = uVar11;
    if (uVar7 != 0) {
      uVar11 = uVar7;
      do {
        uVar12 = *(uint *)(param_2 + uVar11 * 4 + -4);
        uVar16 = uVar12 >> (bVar5 & 0x1f);
        if ((char)bVar5 < '\0') {
          uVar16 = 0;
        }
        local_4044[uVar11] = uVar16 | uVar14 << (bVar3 & 0x1f);
        uVar11 = uVar11 - 1;
        uVar14 = uVar12;
      } while (uVar11 != 0);
    }
    local_4044[0] = *(int *)param_2 << (bVar3 & 0x1f);
    local_28 = auStackY_2044[local_34 + 1];
    local_30 = local_4044 + local_34;
    local_2c = local_4044 + (uVar7 - local_34);
    do {
      uVar12 = local_34;
      uVar14 = local_30[iVar10];
      uVar7 = local_30[iVar10 + 1];
      local_24 = 0x405c3b;
      uVar11 = uVar14;
      uVar16 = uVar7;
      uVar19 = __udivdi3(CONCAT44(uVar7,uVar14),(ulonglong)local_28);
      lVar2 = (uVar19 & 0xffffffff) * (ulonglong)local_28;
      uVar4 = (uint)lVar2;
      uVar17 = uVar14 - uVar4;
      iVar10 = (uVar7 - ((int)((ulonglong)lVar2 >> 0x20) + (int)(uVar19 >> 0x20) * local_28)) -
               (uint)(uVar14 < uVar4);
      if (uVar12 == 0) {
        do {
          if ((int)(uVar19 >> 0x20) == 0) break;
          uVar19 = uVar19 - 1;
          bVar18 = CARRY4(uVar17,local_28);
          uVar17 = uVar17 + local_28;
          iVar15 = iVar10 + (uint)bVar18;
          iVar10 = 0;
        } while (iVar15 == 0);
      }
      else {
        do {
          if ((int)(uVar19 >> 0x20) == 0) {
            lVar2 = (uVar19 & 0xffffffff) * (ulonglong)auStackY_2044[uVar12];
            uVar14 = (uint)((ulonglong)lVar2 >> 0x20);
            local_40 = (uint)lVar2;
            uVar12 = local_34;
            if (uVar14 <= uVar17 && (uint)(local_30[local_24 + -1] < local_40) <= uVar17 - uVar14)
            break;
          }
          uVar19 = uVar19 - 1;
          bVar18 = CARRY4(uVar17,local_28);
          uVar17 = uVar17 + local_28;
          iVar15 = iVar10 + (uint)bVar18;
          iVar10 = 0;
        } while (iVar15 == 0);
      }
      uVar14 = 0;
      iVar10 = 0;
      uVar7 = 0;
      do {
        lVar2 = (uVar19 & 0xffffffff) * (ulonglong)auStackY_2044[uVar7 + 1];
        uVar4 = (uint)lVar2;
        uVar13 = (int)((ulonglong)lVar2 >> 0x20) + (int)(uVar19 >> 0x20) * auStackY_2044[uVar7 + 1];
        uVar17 = uVar4 + uVar14;
        puVar8 = local_2c + uVar7;
        uVar12 = *puVar8;
        *puVar8 = *puVar8 - uVar17;
        uVar12 = -(uint)(uVar12 < uVar17) - (iVar10 + (uint)CARRY4(uVar4,uVar14));
        uVar14 = uVar13 - uVar12;
        iVar10 = -(uint)(uVar13 < uVar12) - ((int)uVar12 >> 0x1f);
        uVar7 = uVar7 + 1;
      } while (uVar16 != uVar7);
      puVar8 = local_30 + local_24 + 1;
      uVar7 = *puVar8;
      *puVar8 = *puVar8 - uVar14;
      *(int *)(param_1 + local_24 * 4) = (int)uVar19;
      if ((int)(-(uint)(uVar7 < uVar14) - iVar10) < 0) {
        *(int *)(param_1 + local_24 * 4) = (int)uVar19 + -1;
        uVar7 = 0;
        uVar14 = 0;
        do {
          uVar12 = local_2c[uVar14];
          uVar17 = uVar7 + local_2c[uVar14];
          uVar4 = auStackY_2044[uVar14 + 1];
          local_2c[uVar14] = uVar17 + auStackY_2044[uVar14 + 1];
          uVar7 = (uint)CARRY4(uVar7,uVar12) + (uint)CARRY4(uVar17,uVar4);
          uVar14 = uVar14 + 1;
        } while (uVar16 != uVar14);
        local_30[local_24 + 1] = local_30[local_24 + 1] + uVar7;
      }
      local_2c = local_2c + -1;
      iVar10 = local_24 + -1;
    } while (local_24 != 0);
  }
LAB_00405aaf:
  local_38 = local_38 ^ local_3c;
  if ((int)local_38 < 0) {
    local_38 = 1;
    do {
      uVar14 = local_38 + ~*(uint *)param_1;
      local_38 = (uint)CARRY4(local_38,~*(uint *)param_1);
      *(uint *)param_1 = uVar14;
      param_1 = (uchar *)((int)param_1 + 4);
      uVar11 = uVar11 - 1;
    } while (uVar11 != 0);
  }
  return (char)local_38;
}

