
/* WARNING: Type propagation algorithm not settling */

byte __cdecl __modei5(uchar *param_1,uchar *param_2,uchar *param_3,uchar *param_4,uint param_5)

{
  uint *puVar1;
  short sVar2;
  longlong lVar3;
  ushort uVar4;
  uchar *puVar5;
  uint uVar6;
  uint uVar7;
  byte bVar8;
  int *piVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  uint uVar13;
  int *piVar14;
  uint uVar15;
  int iVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  bool bVar21;
  byte bVar22;
  ulong64 uVar23;
  uint auStackY_4050 [2048];
  uint auStackY_2050 [2050];
  uint local_48;
  uint local_44;
  int local_40;
  int local_3c;
  uint local_38;
  uint local_34;
  uint local_30;
  uint *local_2c;
  uint local_28;
  int local_24;
  int *piVar24;
  int iVar25;
  
  ___chkstk();
  if (param_5 == 0) {
    uVar18 = 1;
  }
  else {
    uVar4 = (short)((param_5 + 7 & 0x1fff8) >> 3) - 1;
    sVar2 = 0xf;
    if (uVar4 != 0) {
      for (; uVar4 >> sVar2 == 0; sVar2 = sVar2 + -1) {
      }
    }
    bVar22 = 0x1f;
    if (uVar4 != 0) {
      bVar22 = (byte)sVar2;
    }
    uVar13 = 1 << (0x10 - (bVar22 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar18 = 8;
    if (uVar13 < 8) {
      uVar18 = uVar13;
    }
  }
  uVar18 = -uVar18 & ((ushort)(((short)((param_5 & 0xffff) >> 3) + 1) - (ushort)((param_5 & 7) == 0)
                              ) - 1) + uVar18;
  piVar9 = (int *)(uVar18 & 0xffff);
  local_38 = (uint)piVar9 >> 2;
  local_40 = *(int *)(param_2 + local_38 * 4 + -4);
  iVar10 = *(int *)(param_3 + local_38 * 4 + -4);
  if ((local_40 < 0) && ((short)uVar18 != 0)) {
    uVar18 = 1;
    uVar13 = 0;
    do {
      uVar15 = *(uint *)(param_2 + uVar13 * 4);
      *(uint *)(param_4 + uVar13 * 4) = uVar18 + ~uVar15;
      uVar18 = (uint)CARRY4(uVar18,~uVar15);
      uVar13 = uVar13 + 1;
    } while (local_38 != uVar13);
  }
  if (iVar10 < 0) {
    piVar24 = (int *)(param_4 + (int)piVar9);
    if (piVar9 == (int *)0x0) {
      param_3 = (uchar *)piVar24;
      if (local_40 < 0) {
        param_2 = param_4;
      }
      goto LAB_00405ede;
    }
    uVar18 = 1;
    uVar13 = 0;
    do {
      uVar15 = *(uint *)(param_3 + uVar13 * 4);
      piVar24[uVar13] = uVar18 + ~uVar15;
      uVar18 = (uint)CARRY4(uVar18,~uVar15);
      uVar13 = uVar13 + 1;
    } while (local_38 != uVar13);
    if (local_40 < 0) {
      param_2 = param_4;
    }
  }
  else {
    if (local_40 < 0) {
      param_2 = param_4;
    }
    piVar24 = (int *)param_3;
    if (piVar9 == (int *)0x0) goto LAB_00405ede;
  }
  puVar5 = param_1;
  piVar14 = piVar9;
  do {
    puVar5[0] = '\0';
    puVar5[1] = '\0';
    puVar5[2] = '\0';
    puVar5[3] = '\0';
    puVar5 = puVar5 + 4;
    piVar14 = piVar14 + -1;
    param_3 = (uchar *)piVar24;
  } while (piVar14 != (int *)0x0);
LAB_00405ede:
  uVar18 = local_38;
LAB_00405ef0:
  uVar13 = *(uint *)((int)param_2 + (uVar18 - 1) * 4);
  if (uVar13 == 0) goto code_r0x00405ef8;
  uVar15 = *(uint *)((int)param_3 + (local_38 - 1) * 4);
  local_44 = local_38;
  while (local_34 = local_44 - 1, uVar15 == 0) {
    uVar15 = *(uint *)((int)param_3 + (local_44 - 2) * 4);
    local_44 = local_34;
  }
  if (uVar18 - 1 < local_34) {
    if (piVar9 != (int *)0x0) {
      param_3 = (uchar *)0x0;
      do {
        param_1[(int)param_3] = *(uchar *)((int)param_2 + (int)param_3);
        param_3 = (uchar *)((int)param_3 + 1);
      } while (param_3 < piVar9);
    }
    goto LAB_00405f50;
  }
  local_28 = 0x1f;
  if (uVar15 != 0) {
    for (; uVar15 >> local_28 == 0; local_28 = local_28 - 1) {
    }
  }
  local_28 = local_28 ^ 0x1f;
  bVar22 = (byte)local_28;
  bVar8 = (char)((' ' - bVar22) * '\x04') >> 2;
  iVar10 = (uint)bVar8 << 0x18;
  if (local_34 != 0) {
    uVar15 = local_34;
    uVar19 = *(uint *)((int)param_3 + local_34 * 4);
    do {
      uVar7 = *(uint *)((int)param_3 + (uVar15 - 1) * 4);
      uVar6 = uVar7 >> (bVar8 & 0x1f);
      if (iVar10 < 0) {
        uVar6 = 0;
      }
      auStackY_4050[uVar15 + 1] = uVar6 | uVar19 << (bVar22 & 0x1f);
      uVar15 = uVar15 - 1;
      uVar19 = uVar7;
    } while (uVar15 != 0);
  }
  local_3c = (int)(char)bVar8;
  auStackY_4050[1] = *(int *)param_3 << (bVar22 & 0x1f);
  uVar15 = uVar13 >> (bVar8 & 0x1f);
  if (iVar10 < 0) {
    uVar15 = 0;
  }
  *(uint *)((int)auStackY_2050 + uVar18 * 4 + 4) = uVar15;
  if (uVar18 != 1) {
    uVar15 = uVar18;
    do {
      uVar19 = *(uint *)((int)param_2 + (uVar15 - 2) * 4);
      uVar7 = uVar19 >> (bVar8 & 0x1f);
      if (iVar10 < 0) {
        uVar7 = 0;
      }
      auStackY_2050[uVar15] = uVar7 | uVar13 << (bVar22 & 0x1f);
      uVar15 = uVar15 - 1;
      uVar13 = uVar19;
    } while (uVar15 != 1);
  }
  auStackY_2050[1] = *(int *)param_2 << (bVar22 & 0x1f);
  iVar10 = uVar18 - local_44;
  local_2c = (uint *)((int)auStackY_2050 + local_34 * 4 + 4);
  local_48 = auStackY_4050[local_44];
  do {
    uVar15 = local_34;
    uVar13 = local_48;
    uVar18 = local_2c[iVar10];
    local_30 = local_2c[iVar10 + 1];
    iVar25 = 0;
    local_24 = 0x4060fe;
    uVar19 = uVar18;
    uVar23 = __udivdi3(CONCAT44(local_30,uVar18),(ulonglong)local_48);
    iVar11 = (int)(uVar23 >> 0x20);
    uVar6 = (uint)uVar23;
    lVar3 = (uVar23 & 0xffffffff) * (ulonglong)uVar13;
    uVar7 = (uint)lVar3;
    uVar20 = uVar18 - uVar7;
    iVar10 = (local_30 - ((int)((ulonglong)lVar3 >> 0x20) + iVar11 * uVar13)) -
             (uint)(uVar18 < uVar7);
    if (uVar15 == 0) {
      do {
        iVar12 = 0;
        if (iVar11 == 0) break;
        bVar21 = uVar6 != 0;
        uVar6 = uVar6 - 1;
        iVar11 = iVar11 + -1 + (uint)bVar21;
        bVar21 = CARRY4(uVar20,uVar13);
        uVar20 = uVar20 + uVar13;
        iVar16 = iVar10 + (uint)bVar21;
        iVar10 = 0;
        iVar12 = iVar11;
      } while (iVar16 == 0);
    }
    else {
      do {
        if ((iVar11 == 0) &&
           (uVar18 = (uint)((ulonglong)uVar6 * (ulonglong)auStackY_4050[uVar15] >> 0x20),
           uVar13 = local_48,
           uVar18 <= uVar20 &&
           (uint)(local_2c[local_24 + -1] <
                 (uint)((ulonglong)uVar6 * (ulonglong)auStackY_4050[uVar15])) <= uVar20 - uVar18)) {
          iVar12 = 0;
          break;
        }
        bVar21 = uVar6 != 0;
        uVar6 = uVar6 - 1;
        iVar11 = iVar11 + -1 + (uint)bVar21;
        bVar21 = CARRY4(uVar20,uVar13);
        uVar20 = uVar20 + uVar13;
        iVar16 = iVar10 + (uint)bVar21;
        iVar10 = 0;
        iVar12 = iVar11;
      } while (iVar16 == 0);
    }
    uVar18 = 0;
    uVar13 = 0xffffffff;
    iVar10 = 0;
    do {
      lVar3 = (ulonglong)uVar6 * (ulonglong)auStackY_4050[uVar13 + 2];
      uVar7 = (uint)lVar3;
      uVar17 = (int)((ulonglong)lVar3 >> 0x20) + iVar12 * auStackY_4050[uVar13 + 2];
      uVar20 = uVar7 + uVar18;
      puVar1 = (uint *)(uVar19 + 4 + uVar13 * 4);
      uVar15 = *puVar1;
      *puVar1 = *puVar1 - uVar20;
      uVar15 = -(uint)(uVar15 < uVar20) - (iVar10 + (uint)CARRY4(uVar7,uVar18));
      uVar18 = uVar17 - uVar15;
      iVar10 = -(uint)(uVar17 < uVar15) - ((int)uVar15 >> 0x1f);
      uVar13 = uVar13 + 1;
    } while (local_34 != uVar13);
    puVar1 = local_2c + local_24 + 1;
    uVar13 = *puVar1;
    *puVar1 = *puVar1 - uVar18;
    if ((int)(-(uint)(uVar13 < uVar18) - iVar10) < 0) {
      uVar13 = 0;
      uVar18 = 0;
      do {
        puVar1 = (uint *)(uVar19 + uVar18 * 4);
        uVar15 = *puVar1;
        uVar6 = uVar13 + *puVar1;
        uVar7 = auStackY_4050[uVar18 + 1];
        *(uint *)(uVar19 + uVar18 * 4) = uVar6 + auStackY_4050[uVar18 + 1];
        uVar13 = (uint)CARRY4(uVar13,uVar15) + (uint)CARRY4(uVar6,uVar7);
        uVar18 = uVar18 + 1;
      } while (local_44 != uVar18);
      local_2c[local_24 + 1] = local_2c[local_24 + 1] + uVar13;
    }
    iVar10 = local_24 + -1;
  } while (local_24 != 0);
  uVar18 = 0;
  do {
    uVar13 = *(uint *)((int)auStackY_2050 + (uVar18 + 1) * 4 + 4);
    uVar15 = uVar13 << ((byte)local_3c & 0x1f);
    if (iVar25 < 0) {
      uVar15 = 0;
    }
    *(uint *)(param_1 + uVar18 * 4) = uVar15 | auStackY_2050[1] >> ((byte)local_28 & 0x1f);
    uVar18 = uVar18 + 1;
    auStackY_2050[1] = uVar13;
  } while (local_44 != uVar18);
  *(uint *)(param_1 + local_34 * 4) =
       *(uint *)((int)auStackY_2050 + local_34 * 4 + 4) >> ((byte)local_28 & 0x1f);
  if (-1 < local_40) {
    return (byte)local_3c;
  }
  goto LAB_004062bf;
code_r0x00405ef8:
  uVar18 = uVar18 - 1;
  if (uVar18 == 0) {
    param_3 = (uchar *)0x0;
LAB_00405f50:
    bVar22 = (byte)param_3;
    if (local_40 < 0) {
LAB_004062bf:
      uVar18 = 1;
      do {
        bVar22 = CARRY4(uVar18,~*(uint *)param_1);
        uVar13 = uVar18 + ~*(uint *)param_1;
        uVar18 = (uint)bVar22;
        *(uint *)param_1 = uVar13;
        param_1 = (uchar *)((int)param_1 + 4);
        local_38 = local_38 - 1;
      } while (local_38 != 0);
    }
    return bVar22;
  }
  goto LAB_00405ef0;
}

