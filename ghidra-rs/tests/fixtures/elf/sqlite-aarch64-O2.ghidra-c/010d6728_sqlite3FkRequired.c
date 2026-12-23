
undefined8 sqlite3FkRequired(long *param_1,undefined8 *param_2,long param_3,int param_4)

{
  undefined8 *puVar1;
  uint uVar2;
  byte bVar3;
  uint uVar4;
  bool bVar5;
  undefined8 uVar6;
  uint *puVar7;
  long lVar8;
  byte *pbVar9;
  uint *puVar10;
  undefined1 *puVar11;
  uint uVar12;
  int *piVar13;
  ulong uVar14;
  byte *pbVar15;
  long lVar16;
  byte *pbVar17;
  
  if ((*(byte *)(*param_1 + 0x31) >> 6 & 1) == 0) {
    return 0;
  }
  if (*(char *)((long)param_2 + 0x3f) != '\0') {
    return 0;
  }
  if (param_3 == 0) {
    lVar8 = param_2[0xc];
    pbVar9 = (byte *)*param_2;
    puVar7 = (uint *)(lVar8 + 0x50);
    if (*(long *)(lVar8 + 0x60) == 0) {
      puVar10 = (uint *)(lVar8 + 0x54);
    }
    else {
      bVar3 = *pbVar9;
      if (bVar3 == 0) {
        uVar12 = 0;
      }
      else {
        uVar12 = 0;
        pbVar17 = pbVar9;
        do {
          pbVar17 = pbVar17 + 1;
          uVar14 = (ulong)bVar3;
          bVar3 = *pbVar17;
          uVar12 = (uVar12 + (byte)sqlite3UpperToLower[uVar14]) * -0x61c8864f;
        } while (bVar3 != 0);
      }
      uVar2 = *puVar7;
      uVar4 = 0;
      if (uVar2 != 0) {
        uVar4 = uVar12 / uVar2;
      }
      puVar7 = (uint *)(*(long *)(lVar8 + 0x60) + (ulong)(uVar12 - uVar4 * uVar2) * 0x10);
      puVar10 = puVar7;
    }
    uVar12 = *puVar10;
    if (uVar12 != 0) {
      puVar11 = (undefined1 *)(puVar7 + 2);
LAB_010d6a30:
      puVar11 = *(undefined1 **)puVar11;
      uVar12 = uVar12 - 1;
      pbVar17 = *(byte **)((long)puVar11 + 0x18);
      pbVar15 = pbVar9;
      do {
        bVar3 = *pbVar17;
        if (bVar3 == *pbVar15) {
          if (bVar3 == 0) goto LAB_010d6a88;
        }
        else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar15]) goto LAB_010d6a74;
        pbVar17 = pbVar17 + 1;
        pbVar15 = pbVar15 + 1;
      } while( true );
    }
    puVar11 = findElementWithHash_nullElement;
    goto LAB_010d6a88;
  }
  lVar8 = param_2[9];
  bVar5 = false;
  uVar6 = 1;
  if (lVar8 != 0) {
LAB_010d67b4:
    uVar14 = (ulong)*(uint *)(lVar8 + 0x28);
    if (0 < (int)*(uint *)(lVar8 + 0x28)) {
      piVar13 = (int *)(lVar8 + 0x40);
      do {
        if ((-1 < *(int *)(param_3 + (long)*piVar13 * 4)) ||
           ((param_4 != 0 && (*piVar13 == (int)*(short *)((long)param_2 + 0x34))))) {
          pbVar9 = (byte *)*param_2;
          pbVar17 = *(byte **)(lVar8 + 0x10);
          if (pbVar9 != (byte *)0x0) {
            if (pbVar17 == (byte *)0x0) goto LAB_010d67a8;
            goto LAB_010d680c;
          }
          if (pbVar17 != (byte *)0x0) goto LAB_010d67a8;
          goto LAB_010d6830;
        }
        uVar14 = uVar14 - 1;
        piVar13 = piVar13 + 4;
      } while (uVar14 != 0);
    }
    goto LAB_010d67ac;
  }
LAB_010d6760:
  lVar8 = param_2[0xc];
  pbVar9 = (byte *)*param_2;
  puVar7 = (uint *)(lVar8 + 0x50);
  if (*(long *)(lVar8 + 0x60) == 0) {
    uVar12 = *(uint *)(lVar8 + 0x54);
  }
  else {
    bVar3 = *pbVar9;
    if (bVar3 == 0) {
      uVar12 = 0;
    }
    else {
      uVar12 = 0;
      pbVar17 = pbVar9;
      do {
        pbVar17 = pbVar17 + 1;
        uVar14 = (ulong)bVar3;
        bVar3 = *pbVar17;
        uVar12 = (uVar12 + (byte)sqlite3UpperToLower[uVar14]) * -0x61c8864f;
      } while (bVar3 != 0);
    }
    uVar2 = *puVar7;
    uVar4 = 0;
    if (uVar2 != 0) {
      uVar4 = uVar12 / uVar2;
    }
    puVar7 = (uint *)(*(long *)(lVar8 + 0x60) + (ulong)(uVar12 - uVar4 * uVar2) * 0x10);
    uVar12 = *puVar7;
  }
  if (uVar12 != 0) {
    puVar11 = (undefined1 *)(puVar7 + 2);
LAB_010d69a4:
    puVar11 = *(undefined1 **)puVar11;
    uVar12 = uVar12 - 1;
    pbVar17 = *(byte **)((long)puVar11 + 0x18);
    pbVar15 = pbVar9;
    do {
      bVar3 = *pbVar17;
      if (bVar3 == *pbVar15) {
        if (bVar3 == 0) goto LAB_010d689c;
      }
      else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar15]) goto LAB_010d69e8;
      pbVar17 = pbVar17 + 1;
      pbVar15 = pbVar15 + 1;
    } while( true );
  }
  puVar11 = findElementWithHash_nullElement;
LAB_010d689c:
  lVar8 = *(long *)((long)puVar11 + 0x10);
  do {
    if (lVar8 == 0) {
      if (bVar5) {
        return uVar6;
      }
      return 0;
    }
    if (0 < (int)*(uint *)(lVar8 + 0x28)) {
      uVar14 = 0;
      do {
        if (0 < *(short *)((long)param_2 + 0x36)) {
          lVar16 = 0;
          pbVar9 = *(byte **)(lVar8 + uVar14 * 0x10 + 0x48);
          do {
            if ((-1 < *(int *)(param_3 + lVar16 * 4)) ||
               ((param_4 != 0 && (lVar16 == *(short *)((long)param_2 + 0x34))))) {
              puVar1 = (undefined8 *)(param_2[1] + lVar16 * 0x10);
              if (pbVar9 != (byte *)0x0) {
                pbVar17 = (byte *)*puVar1;
                pbVar15 = pbVar9;
                do {
                  bVar3 = *pbVar17;
                  if (bVar3 == *pbVar15) {
                    if (bVar3 == 0) goto LAB_010d68ac;
                  }
                  else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar15])
                  goto LAB_010d68f4;
                  pbVar17 = pbVar17 + 1;
                  pbVar15 = pbVar15 + 1;
                } while( true );
              }
              if ((*(ushort *)((long)puVar1 + 0xe) & 1) != 0) {
LAB_010d68ac:
                if (*(char *)(lVar8 + 0x2e) != '\0') {
                  return 2;
                }
                bVar5 = true;
                goto LAB_010d68b8;
              }
            }
LAB_010d68f4:
            lVar16 = lVar16 + 1;
          } while (lVar16 != *(short *)((long)param_2 + 0x36));
        }
        uVar14 = uVar14 + 1;
      } while (uVar14 != *(uint *)(lVar8 + 0x28));
    }
LAB_010d68b8:
    lVar8 = *(long *)(lVar8 + 0x18);
  } while( true );
LAB_010d6a74:
  if (uVar12 == 0) goto code_r0x010d6a78;
  goto LAB_010d6a30;
LAB_010d680c:
  uVar12 = (uint)*pbVar9;
  if (uVar12 == *pbVar17) {
    if (uVar12 == 0) goto LAB_010d6830;
  }
  else if (sqlite3UpperToLower[uVar12] != sqlite3UpperToLower[(uint)*pbVar17]) goto LAB_010d67a8;
  pbVar9 = pbVar9 + 1;
  pbVar17 = pbVar17 + 1;
  goto LAB_010d680c;
LAB_010d6830:
  bVar5 = true;
  uVar6 = 2;
  goto LAB_010d67ac;
LAB_010d67a8:
  bVar5 = true;
LAB_010d67ac:
  lVar8 = *(long *)(lVar8 + 8);
  if (lVar8 == 0) goto LAB_010d6760;
  goto LAB_010d67b4;
LAB_010d69e8:
  if (uVar12 == 0) goto code_r0x010d69ec;
  goto LAB_010d69a4;
code_r0x010d69ec:
  puVar11 = findElementWithHash_nullElement;
  goto LAB_010d689c;
code_r0x010d6a78:
  puVar11 = findElementWithHash_nullElement;
LAB_010d6a88:
  if (*(long *)((long)puVar11 + 0x10) != 0) {
    return 1;
  }
  if (param_2[9] == 0) {
    return 0;
  }
  return 1;
}

