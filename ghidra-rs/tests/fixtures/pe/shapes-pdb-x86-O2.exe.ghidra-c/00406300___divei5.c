
/* WARNING: Type propagation algorithm not settling */

undefined1 __cdecl
__divei5(uchar *param_1,uchar *param_2,uchar *param_3,uchar *param_4,uint param_5)

{
  uint *puVar1;
  short sVar2;
  longlong lVar3;
  byte bVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  byte bVar9;
  ushort uVar10;
  uchar *puVar11;
  int iVar12;
  uint uVar13;
  int iVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  bool bVar18;
  ulonglong uVar19;
  uint auStackY_404c [2049];
  uint auStackY_2048 [2049];
  uint local_44;
  uint local_40;
  uint local_3c;
  int local_38;
  int local_34;
  uint local_30;
  uint *local_2c;
  uint local_28;
  int local_24;
  int *piVar20;
  
  ___chkstk();
  if (param_5 == 0) {
    uVar5 = 1;
  }
  else {
    uVar10 = (short)((param_5 + 7 & 0x1fff8) >> 3) - 1;
    sVar2 = 0xf;
    if (uVar10 != 0) {
      for (; uVar10 >> sVar2 == 0; sVar2 = sVar2 + -1) {
      }
    }
    bVar4 = 0x1f;
    if (uVar10 != 0) {
      bVar4 = (byte)sVar2;
    }
    uVar15 = 1 << (0x10 - (bVar4 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar5 = 8;
    if (uVar15 < 8) {
      uVar5 = uVar15;
    }
  }
  uVar15 = -uVar5 & ((ushort)(((short)((param_5 & 0xffff) >> 3) + 1) - (ushort)((param_5 & 7) == 0))
                    - 1) + uVar5;
  uVar5 = uVar15 & 0xffff;
  local_44 = uVar5 >> 2;
  local_30 = *(uint *)(param_2 + local_44 * 4 + -4);
  local_40 = *(uint *)(param_3 + local_44 * 4 + -4);
  if (((int)local_30 < 0) && ((short)uVar15 != 0)) {
    uVar7 = 1;
    uVar15 = 0;
    do {
      uVar6 = *(uint *)(param_2 + uVar15 * 4);
      *(uint *)(param_4 + uVar15 * 4) = uVar7 + ~uVar6;
      uVar7 = (uint)CARRY4(uVar7,~uVar6);
      uVar15 = uVar15 + 1;
    } while (local_44 != uVar15);
  }
  if ((int)local_40 < 0) {
    piVar20 = (int *)(param_4 + uVar5);
    if (uVar5 == 0) {
      param_3 = (uchar *)piVar20;
      if ((int)local_30 < 0) {
        param_2 = param_4;
      }
      goto LAB_00406430;
    }
    uVar15 = 1;
    uVar7 = 0;
    do {
      uVar6 = *(uint *)(param_3 + uVar7 * 4);
      piVar20[uVar7] = uVar15 + ~uVar6;
      uVar15 = (uint)CARRY4(uVar15,~uVar6);
      uVar7 = uVar7 + 1;
    } while (local_44 != uVar7);
    if ((int)local_30 < 0) {
      param_2 = param_4;
    }
  }
  else {
    if ((int)local_30 < 0) {
      param_2 = param_4;
    }
    piVar20 = (int *)param_3;
    if (uVar5 == 0) goto LAB_00406430;
  }
  puVar11 = param_1;
  do {
    puVar11[0] = '\0';
    puVar11[1] = '\0';
    puVar11[2] = '\0';
    puVar11[3] = '\0';
    puVar11 = puVar11 + 4;
    uVar5 = uVar5 - 4;
  } while (uVar5 != 0);
  param_3 = (uchar *)piVar20;
LAB_00406430:
  local_38 = local_44 * -4;
  uVar5 = local_44;
  while (uVar15 = *(uint *)((int)param_2 + (uVar5 - 1) * 4), uVar15 == 0) {
    uVar5 = uVar5 - 1;
    local_38 = local_38 + 4;
    if (uVar5 == 0) goto LAB_004064aa;
  }
  uVar7 = *(uint *)((int)param_3 + (local_44 - 1) * 4);
  if (uVar7 == 0) {
    local_28 = local_44 - 1;
    do {
      local_3c = local_28;
      uVar7 = *(uint *)((int)param_3 + (local_3c - 1) * 4);
      local_28 = local_3c - 1;
    } while (uVar7 == 0);
  }
  else {
    local_28 = local_44 - 1;
    local_3c = local_44;
  }
  if (local_28 <= uVar5 - 1) {
    iVar12 = 0x1f;
    if (uVar7 != 0) {
      for (; uVar7 >> iVar12 == 0; iVar12 = iVar12 + -1) {
      }
    }
    bVar4 = (byte)iVar12 ^ 0x1f;
    bVar9 = (char)((' ' - bVar4) * '\x04') >> 2;
    if (local_28 != 0) {
      if ((char)bVar9 < '\0') {
        uVar7 = local_28;
        do {
          auStackY_2048[uVar7 + 1] = *(int *)((int)param_3 + uVar7 * 4) << (bVar4 & 0x1f);
          uVar7 = uVar7 - 1;
        } while (uVar7 != 0);
      }
      else {
        uVar7 = *(uint *)((int)param_3 + local_28 * 4);
        uVar6 = local_28;
        do {
          uVar16 = uVar7 << (bVar4 & 0x1f);
          uVar7 = *(uint *)((int)param_3 + (uVar6 - 1) * 4);
          auStackY_2048[uVar6 + 1] = uVar7 >> (bVar9 & 0x1f) | uVar16;
          uVar6 = uVar6 - 1;
        } while (uVar6 != 0);
      }
    }
    auStackY_2048[1] = *(int *)param_3 << (bVar4 & 0x1f);
    uVar7 = uVar15 >> (bVar9 & 0x1f);
    if ((char)bVar9 < '\0') {
      uVar7 = 0;
    }
    *(uint *)((int)auStackY_404c + uVar5 * 4 + 4) = uVar7;
    if (uVar5 != 1) {
      uVar7 = uVar5;
      do {
        uVar6 = uVar15 << (bVar4 & 0x1f);
        uVar15 = *(uint *)((int)param_2 + (uVar7 - 2) * 4);
        uVar16 = uVar15 >> (bVar9 & 0x1f);
        if ((char)bVar9 < '\0') {
          uVar16 = 0;
        }
        auStackY_404c[uVar7] = uVar16 | uVar6;
        uVar7 = uVar7 - 1;
      } while (uVar7 != 1);
    }
    auStackY_404c[1] = *(int *)param_2 << (bVar4 & 0x1f);
    iVar12 = uVar5 - local_3c;
    local_2c = (uint *)((int)auStackY_404c + local_28 * 4 + 4);
    local_34 = local_28 + 1;
    uVar5 = auStackY_2048[local_28 + 1];
    do {
      uVar15 = local_2c[iVar12];
      uVar7 = local_2c[iVar12 + 1];
      local_24 = 0x40665c;
      uVar6 = uVar15;
      uVar16 = uVar5;
      uVar19 = __udivdi3(CONCAT44(uVar7,uVar15),(ulonglong)uVar5);
      lVar3 = (uVar19 & 0xffffffff) * (ulonglong)uVar5;
      uVar8 = (uint)lVar3;
      uVar17 = uVar15 - uVar8;
      iVar12 = (uVar7 - ((int)((ulonglong)lVar3 >> 0x20) + (int)(uVar19 >> 0x20) * uVar5)) -
               (uint)(uVar15 < uVar8);
      if (local_28 == 0) {
        do {
          if ((int)(uVar19 >> 0x20) == 0) break;
          uVar19 = uVar19 - 1;
          bVar18 = CARRY4(uVar17,uVar5);
          uVar17 = uVar17 + uVar5;
          iVar14 = iVar12 + (uint)bVar18;
          iVar12 = 0;
        } while (iVar14 == 0);
      }
      else {
        do {
          if (((int)(uVar19 >> 0x20) == 0) &&
             (lVar3 = (uVar19 & 0xffffffff) * (ulonglong)auStackY_2048[local_28],
             uVar15 = (uint)((ulonglong)lVar3 >> 0x20), uVar5 = uVar16,
             uVar15 <= uVar17 && (uint)(local_2c[uVar6 - 1] < (uint)lVar3) <= uVar17 - uVar15))
          break;
          uVar19 = uVar19 - 1;
          bVar18 = CARRY4(uVar17,uVar5);
          uVar17 = uVar17 + uVar5;
          iVar14 = iVar12 + (uint)bVar18;
          iVar12 = 0;
        } while (iVar14 == 0);
      }
      uVar5 = 0;
      uVar15 = 0xffffffff;
      iVar12 = 0;
      do {
        lVar3 = (uVar19 & 0xffffffff) * (ulonglong)auStackY_2048[uVar15 + 2];
        uVar8 = (uint)lVar3;
        uVar13 = (int)((ulonglong)lVar3 >> 0x20) + (int)(uVar19 >> 0x20) * auStackY_2048[uVar15 + 2]
        ;
        uVar17 = uVar8 + uVar5;
        puVar1 = (uint *)(local_24 + 4 + uVar15 * 4);
        uVar7 = *puVar1;
        *puVar1 = *puVar1 - uVar17;
        uVar7 = -(uint)(uVar7 < uVar17) - (iVar12 + (uint)CARRY4(uVar8,uVar5));
        uVar5 = uVar13 - uVar7;
        iVar12 = -(uint)(uVar13 < uVar7) - ((int)uVar7 >> 0x1f);
        uVar15 = uVar15 + 1;
      } while (local_28 != uVar15);
      puVar1 = local_2c + uVar6 + 1;
      uVar15 = *puVar1;
      *puVar1 = *puVar1 - uVar5;
      *(int *)(param_1 + uVar6 * 4) = (int)uVar19;
      if ((int)(-(uint)(uVar15 < uVar5) - iVar12) < 0) {
        uVar5 = 0;
        *(int *)(param_1 + uVar6 * 4) = (int)uVar19 + -1;
        iVar12 = 0;
        do {
          puVar1 = (uint *)(local_24 + iVar12 * 4);
          uVar15 = *puVar1;
          uVar8 = uVar5 + *puVar1;
          uVar7 = auStackY_2048[iVar12 + 1];
          *(uint *)(local_24 + iVar12 * 4) = uVar8 + auStackY_2048[iVar12 + 1];
          uVar5 = (uint)CARRY4(uVar5,uVar15) + (uint)CARRY4(uVar8,uVar7);
          iVar12 = iVar12 + 1;
        } while (local_34 != iVar12);
        local_2c[uVar6 + 1] = local_2c[uVar6 + 1] + uVar5;
      }
      iVar12 = uVar6 - 1;
      uVar5 = uVar16;
    } while (uVar6 != 0);
  }
LAB_004064aa:
  local_40 = local_40 ^ local_30;
  if ((int)local_40 < 0) {
    local_40 = 1;
    do {
      uVar5 = local_40 + ~*(uint *)param_1;
      local_40 = (uint)CARRY4(local_40,~*(uint *)param_1);
      *(uint *)param_1 = uVar5;
      param_1 = (uchar *)((int)param_1 + 4);
      local_44 = local_44 - 1;
    } while (local_44 != 0);
  }
  return (char)local_40;
}

