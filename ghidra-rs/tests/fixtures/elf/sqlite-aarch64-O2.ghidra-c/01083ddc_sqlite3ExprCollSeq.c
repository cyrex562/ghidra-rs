
undefined8 * sqlite3ExprCollSeq(long *param_1,byte *param_2)

{
  uint uVar1;
  byte bVar2;
  ushort uVar3;
  uint uVar4;
  undefined8 *puVar5;
  usize uVar6;
  undefined8 *puVar7;
  byte *pbVar8;
  uint *puVar9;
  ulong uVar10;
  uint *puVar11;
  undefined1 *puVar12;
  uint uVar13;
  byte *pbVar14;
  c_char *pcVar15;
  long lVar16;
  
  if (param_2 == (byte *)0x0) {
    return (undefined8 *)0x0;
  }
  lVar16 = *param_1;
  while( true ) {
    bVar2 = *param_2;
    if (bVar2 == 0xaf) {
      bVar2 = param_2[2];
    }
    if (0xa7 < bVar2) break;
    if (bVar2 < 0x70) {
      if (bVar2 == 0x24) {
LAB_01083df8:
        pbVar8 = *(byte **)(param_2 + 0x10);
        goto LAB_01083dfc;
      }
      if (bVar2 == 0x4d) goto LAB_01083e5c;
    }
    else {
      if (bVar2 == 0xa6) goto LAB_01083e5c;
LAB_01083e64:
      if (bVar2 == 0x70) {
        puVar5 = (undefined8 *)
                 sqlite3GetCollSeq(param_1,*(undefined1 *)(lVar16 + 0x60),0,
                                   *(undefined8 *)(param_2 + 8));
        goto LAB_01083ee8;
      }
    }
LAB_01083e6c:
    if ((param_2[5] & 1) == 0) goto LAB_01084054;
    pbVar8 = *(byte **)(param_2 + 0x10);
    if ((pbVar8 == (byte *)0x0) || ((pbVar8[5] & 1) == 0)) {
      pbVar8 = *(byte **)(param_2 + 0x18);
      puVar11 = *(uint **)(param_2 + 0x20);
      if ((puVar11 != (uint *)0x0) && (*(char *)(lVar16 + 99) == '\0')) {
        uVar10 = (ulong)*puVar11;
        puVar9 = puVar11 + 2;
        if (0 < (int)*puVar11) {
          do {
            if (((*(byte **)puVar9)[5] & 1) != 0) {
              pbVar8 = *(byte **)puVar9;
              break;
            }
            uVar10 = uVar10 - 1;
            puVar9 = puVar9 + 6;
          } while (uVar10 != 0);
        }
      }
    }
LAB_01083dfc:
    param_2 = pbVar8;
    if (param_2 == (byte *)0x0) goto LAB_01084054;
  }
  if (bVar2 == 0xb0) {
    pbVar8 = *(byte **)(*(long *)(param_2 + 0x20) + 8);
    goto LAB_01083dfc;
  }
  if (bVar2 == 0xad) goto LAB_01083df8;
  if (bVar2 != 0xa8) goto LAB_01083e6c;
LAB_01083e5c:
  if (*(long *)(param_2 + 0x40) == 0) goto LAB_01083e64;
  if ((long)*(short *)(param_2 + 0x30) < 0) goto LAB_01084054;
  puVar5 = (undefined8 *)
           (*(long *)(*(long *)(param_2 + 0x40) + 8) + (long)*(short *)(param_2 + 0x30) * 0x10);
  uVar3 = *(ushort *)((long)puVar5 + 0xe);
  if ((uVar3 >> 9 & 1) == 0) {
    puVar5 = *(undefined8 **)(lVar16 + 0x10);
    goto LAB_01083ee8;
  }
  pcVar15 = (c_char *)*puVar5;
  uVar6 = strlen(pcVar15);
  pcVar15 = pcVar15 + uVar6;
  if ((uVar3 >> 2 & 1) != 0) {
    uVar6 = strlen(pcVar15 + 1);
    pcVar15 = pcVar15 + uVar6 + 1;
  }
  puVar11 = (uint *)(lVar16 + 0x260);
  if (*(long *)(lVar16 + 0x270) == 0) {
    puVar9 = (uint *)(lVar16 + 0x264);
  }
  else {
    bVar2 = pcVar15[1];
    if (bVar2 == 0) {
      uVar13 = 0;
    }
    else {
      uVar13 = 0;
      pbVar8 = pcVar15 + 2;
      do {
        uVar10 = (ulong)bVar2;
        bVar2 = *pbVar8;
        uVar13 = (uVar13 + (byte)sqlite3UpperToLower[uVar10]) * -0x61c8864f;
        pbVar8 = pbVar8 + 1;
      } while (bVar2 != 0);
    }
    uVar1 = *puVar11;
    uVar4 = 0;
    if (uVar1 != 0) {
      uVar4 = uVar13 / uVar1;
    }
    puVar11 = (uint *)(*(long *)(lVar16 + 0x270) + (ulong)(uVar13 - uVar4 * uVar1) * 0x10);
    puVar9 = puVar11;
  }
  uVar13 = *puVar9;
  if (uVar13 == 0) {
    puVar12 = findElementWithHash_nullElement;
    goto LAB_01084038;
  }
  puVar12 = (undefined1 *)(puVar11 + 2);
LAB_01083fe0:
  puVar12 = *(undefined1 **)puVar12;
  uVar13 = uVar13 - 1;
  pbVar8 = *(byte **)((long)puVar12 + 0x18);
  pbVar14 = pcVar15 + 1;
  do {
    bVar2 = *pbVar8;
    if (bVar2 == *pbVar14) {
      if (bVar2 == 0) goto LAB_01084038;
    }
    else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar14]) break;
    pbVar8 = pbVar8 + 1;
    pbVar14 = pbVar14 + 1;
  } while( true );
  if (uVar13 == 0) {
    puVar12 = findElementWithHash_nullElement;
LAB_01084038:
    if (*(long *)((long)puVar12 + 0x10) == 0) {
LAB_01084054:
      puVar7 = (undefined8 *)0x0;
    }
    else {
      puVar5 = (undefined8 *)
               (*(long *)((long)puVar12 + 0x10) + (ulong)*(byte *)(lVar16 + 0x60) * 0x28 + -0x28);
LAB_01083ee8:
      puVar7 = puVar5;
      if ((puVar5 != (undefined8 *)0x0) && (puVar5[3] == 0)) {
        lVar16 = sqlite3GetCollSeq(param_1,*(undefined1 *)(*param_1 + 0x60),puVar5,*puVar5);
        puVar7 = (undefined8 *)0x0;
        if (lVar16 != 0) {
          puVar7 = puVar5;
        }
      }
    }
    return puVar7;
  }
  goto LAB_01083fe0;
}

