
undefined1 __cdecl
__udivei5(uchar *param_1,uchar *param_2,uchar *param_3,uchar *param_4,uint param_5)

{
  short sVar1;
  longlong lVar2;
  byte bVar3;
  uint *puVar4;
  uint uVar5;
  uint *puVar6;
  byte bVar7;
  ushort uVar8;
  uint uVar9;
  int iVar10;
  uchar *puVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  int iVar16;
  bool bVar17;
  ulonglong uVar18;
  uint local_4034 [2048];
  uint auStackY_2034 [2049];
  uint local_30;
  int local_2c;
  uint local_28;
  int local_24;
  uint *puVar19;
  
  ___chkstk();
  if (param_5 == 0) {
    uVar9 = 1;
  }
  else {
    uVar8 = (short)((param_5 + 7 & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar8 != 0) {
      for (; uVar8 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    bVar3 = 0x1f;
    if (uVar8 != 0) {
      bVar3 = (byte)sVar1;
    }
    uVar14 = 1 << (0x10 - (bVar3 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar9 = 8;
    if (uVar14 < 8) {
      uVar9 = uVar14;
    }
  }
  uVar9 = -uVar9 & ((ushort)(((short)((param_5 & 0xffff) >> 3) + 1) - (ushort)((param_5 & 7) == 0))
                   - 1) + uVar9;
  uVar14 = uVar9 & 0xffff;
  puVar4 = (uint *)(uVar14 >> 2);
  if ((short)uVar9 != 0) {
    puVar11 = param_1;
    do {
      puVar11[0] = '\0';
      puVar11[1] = '\0';
      puVar11[2] = '\0';
      puVar11[3] = '\0';
      puVar11 = puVar11 + 4;
      uVar14 = uVar14 - 4;
    } while (uVar14 != 0);
  }
  uVar9 = *(uint *)(param_2 + (int)puVar4 * 4 + -4);
  local_28 = (int)puVar4 - 1;
  uVar14 = local_28;
  if (uVar9 == 0) {
    do {
      if (uVar14 == 0) goto LAB_0040520f;
      uVar9 = *(uint *)(param_2 + uVar14 * 4 + -4);
      uVar14 = uVar14 - 1;
    } while (uVar9 == 0);
  }
  puVar4 = *(uint **)(param_3 + (int)puVar4 * 4 + -4);
  while (puVar4 == (uint *)0x0) {
    iVar10 = local_28 * 4;
    local_28 = local_28 - 1;
    puVar4 = *(uint **)(param_3 + iVar10 + -4);
  }
  iVar10 = uVar14 - local_28;
  if (local_28 <= uVar14) {
    iVar16 = 0x1f;
    if (puVar4 != (uint *)0x0) {
      for (; (uint)puVar4 >> iVar16 == 0; iVar16 = iVar16 + -1) {
      }
    }
    bVar7 = (byte)iVar16 ^ 0x1f;
    bVar3 = (char)((' ' - bVar7) * '\x04') >> 2;
    if (local_28 != 0) {
      uVar5 = local_28;
      if ((char)bVar3 < '\0') {
        do {
          auStackY_2034[uVar5 + 1] = *(int *)(param_3 + uVar5 * 4) << (bVar7 & 0x1f);
          uVar5 = uVar5 - 1;
        } while (uVar5 != 0);
      }
      else {
        uVar5 = *(uint *)(param_3 + local_28 * 4);
        uVar12 = local_28;
        do {
          uVar15 = uVar5 << (bVar7 & 0x1f);
          uVar5 = *(uint *)(param_3 + uVar12 * 4 + -4);
          auStackY_2034[uVar12 + 1] = uVar5 >> (bVar3 & 0x1f) | uVar15;
          uVar12 = uVar12 - 1;
        } while (uVar12 != 0);
      }
    }
    auStackY_2034[1] = *(int *)param_3 << (bVar7 & 0x1f);
    uVar5 = uVar9 >> (bVar3 & 0x1f);
    if ((char)bVar3 < '\0') {
      uVar5 = 0;
    }
    local_4034[uVar14 + 1] = uVar5;
    if (uVar14 != 0) {
      if ((char)bVar3 < '\0') {
        do {
          local_4034[uVar14] = *(int *)(param_2 + uVar14 * 4) << (bVar7 & 0x1f);
          uVar14 = uVar14 - 1;
        } while (uVar14 != 0);
      }
      else {
        do {
          uVar5 = uVar9 << (bVar7 & 0x1f);
          uVar9 = *(uint *)(param_2 + uVar14 * 4 + -4);
          local_4034[uVar14] = uVar9 >> (bVar3 & 0x1f) | uVar5;
          uVar14 = uVar14 - 1;
        } while (uVar14 != 0);
      }
    }
    local_4034[0] = *(int *)param_2 << (bVar7 & 0x1f);
    puVar19 = local_4034 + local_28;
    local_30 = auStackY_2034[local_28 + 1];
    local_2c = local_28 + 1;
    do {
      uVar14 = local_30;
      puVar4 = (uint *)puVar19[iVar10];
      uVar9 = puVar19[iVar10 + 1];
      local_24 = 0x405389;
      puVar19 = puVar4;
      uVar5 = uVar9;
      uVar18 = __udivdi3(CONCAT44(uVar9,puVar4),(ulonglong)local_30);
      lVar2 = (uVar18 & 0xffffffff) * (ulonglong)uVar14;
      puVar6 = (uint *)lVar2;
      uVar12 = (int)puVar4 - (int)puVar6;
      iVar10 = (uVar9 - ((int)((ulonglong)lVar2 >> 0x20) + (int)(uVar18 >> 0x20) * uVar14)) -
               (uint)(puVar4 < puVar6);
      if (local_28 == 0) {
        do {
          if ((int)(uVar18 >> 0x20) == 0) break;
          uVar18 = uVar18 - 1;
          bVar17 = CARRY4(uVar12,uVar14);
          uVar12 = uVar12 + uVar14;
          iVar16 = iVar10 + (uint)bVar17;
          iVar10 = 0;
        } while (iVar16 == 0);
      }
      else {
        do {
          if (((int)(uVar18 >> 0x20) == 0) &&
             (lVar2 = (uVar18 & 0xffffffff) * (ulonglong)auStackY_2034[local_28],
             uVar9 = (uint)((ulonglong)lVar2 >> 0x20), uVar14 = local_30,
             uVar9 <= uVar12 && (uint)(puVar19[uVar5 - 1] < (uint)lVar2) <= uVar12 - uVar9)) break;
          uVar18 = uVar18 - 1;
          bVar17 = CARRY4(uVar12,uVar14);
          uVar12 = uVar12 + uVar14;
          iVar16 = iVar10 + (uint)bVar17;
          iVar10 = 0;
        } while (iVar16 == 0);
      }
      uVar9 = 0;
      iVar10 = 0;
      iVar16 = 0;
      do {
        lVar2 = (uVar18 & 0xffffffff) * (ulonglong)auStackY_2034[iVar16 + 1];
        uVar12 = (uint)lVar2;
        uVar13 = (int)((ulonglong)lVar2 >> 0x20) + (int)(uVar18 >> 0x20) * auStackY_2034[iVar16 + 1]
        ;
        uVar15 = uVar12 + uVar9;
        puVar4 = (uint *)(local_24 + iVar16 * 4);
        uVar14 = *puVar4;
        *puVar4 = *puVar4 - uVar15;
        uVar14 = -(uint)(uVar14 < uVar15) - (iVar10 + (uint)CARRY4(uVar12,uVar9));
        uVar9 = uVar13 - uVar14;
        iVar10 = -(uint)(uVar13 < uVar14) - ((int)uVar14 >> 0x1f);
        iVar16 = iVar16 + 1;
      } while (local_2c != iVar16);
      puVar4 = puVar19 + uVar5 + 1;
      uVar14 = *puVar4;
      *puVar4 = *puVar4 - uVar9;
      *(int *)(param_1 + uVar5 * 4) = (int)uVar18;
      puVar4 = (uint *)param_1;
      if ((int)(-(uint)(uVar14 < uVar9) - iVar10) < 0) {
        uVar9 = 0;
        *(int *)(param_1 + uVar5 * 4) = (int)uVar18 + -1;
        iVar10 = 0;
        do {
          puVar4 = (uint *)(local_24 + iVar10 * 4);
          uVar14 = *puVar4;
          uVar15 = uVar9 + *puVar4;
          uVar12 = auStackY_2034[iVar10 + 1];
          *(uint *)(local_24 + iVar10 * 4) = uVar15 + auStackY_2034[iVar10 + 1];
          uVar9 = (uint)CARRY4(uVar9,uVar14) + (uint)CARRY4(uVar15,uVar12);
          iVar10 = iVar10 + 1;
        } while (local_2c != iVar10);
        puVar19[uVar5 + 1] = puVar19[uVar5 + 1] + uVar9;
        puVar4 = puVar19;
      }
      iVar10 = uVar5 - 1;
    } while (uVar5 != 0);
  }
LAB_0040520f:
  return (char)puVar4;
}

