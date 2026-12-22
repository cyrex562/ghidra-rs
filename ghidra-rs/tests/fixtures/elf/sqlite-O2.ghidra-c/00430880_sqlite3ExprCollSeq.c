
undefined8 * sqlite3ExprCollSeq(long *param_1,byte *param_2)

{
  byte bVar1;
  char cVar2;
  ushort uVar3;
  int *piVar4;
  uint uVar5;
  int *piVar6;
  char *pcVar7;
  char *pcVar8;
  long lVar9;
  undefined8 *puVar10;
  byte *pbVar11;
  byte *pbVar12;
  
  if (param_2 == (byte *)0x0) {
    return (undefined8 *)0x0;
  }
  lVar9 = *param_1;
LAB_004308a0:
  bVar1 = *param_2;
  if (bVar1 != 0xaf) goto LAB_004308ae;
LAB_004308aa:
  bVar1 = param_2[2];
LAB_004308ae:
  uVar5 = (uint)bVar1;
  if ((uVar5 - 0xa6 & 0xfffffffd) == 0) goto LAB_00430910;
LAB_004308b9:
  if (uVar5 == 0x4d) goto LAB_00430910;
  if ((uVar5 == 0x24) || (uVar5 == 0xad)) {
    pbVar12 = *(byte **)(param_2 + 0x10);
    goto LAB_0043093c;
  }
  if (uVar5 == 0xb0) {
    pbVar12 = *(byte **)(*(long *)(param_2 + 0x20) + 8);
    goto LAB_0043093c;
  }
  pbVar11 = param_2;
  if (uVar5 == 0x70) {
    puVar10 = (undefined8 *)
              sqlite3GetCollSeq(param_1,*(undefined1 *)(lVar9 + 0x60),0,*(undefined8 *)(param_2 + 8)
                               );
LAB_004309fa:
    if (puVar10 == (undefined8 *)0x0) {
      return (undefined8 *)0x0;
    }
    if (puVar10[3] != 0) {
      return puVar10;
    }
    lVar9 = sqlite3GetCollSeq(param_1,*(undefined1 *)(*param_1 + 0x60),puVar10,*puVar10);
    if (lVar9 == 0) {
      return (undefined8 *)0x0;
    }
    return puVar10;
  }
  do {
    if ((pbVar11[5] & 1) == 0) {
      return (undefined8 *)0x0;
    }
    param_2 = *(byte **)(pbVar11 + 0x10);
    if ((param_2 == (byte *)0x0) || ((param_2[5] & 1) == 0)) {
      pbVar12 = *(byte **)(pbVar11 + 0x18);
      piVar4 = *(int **)(pbVar11 + 0x20);
      if ((piVar4 == (int *)0x0) || ((*(char *)(lVar9 + 99) != '\0' || (*piVar4 < 1))))
      goto LAB_0043093c;
      piVar6 = piVar4 + 2;
      piVar4 = piVar6 + (long)*piVar4 * 6;
      goto LAB_00430980;
    }
    uVar5 = (uint)*param_2;
    if (uVar5 == 0xaf) goto LAB_004308aa;
    if ((uVar5 - 0xa6 & 0xfffffffd) != 0) goto LAB_004308b9;
LAB_00430910:
    pbVar11 = param_2;
  } while (*(long *)(param_2 + 0x40) == 0);
  if (*(short *)(param_2 + 0x30) < 0) {
    return (undefined8 *)0x0;
  }
  puVar10 = (undefined8 *)
            ((long)*(short *)(param_2 + 0x30) * 0x10 + *(long *)(*(long *)(param_2 + 0x40) + 8));
  uVar3 = *(ushort *)((long)puVar10 + 0xe);
  if ((uVar3 & 0x200) == 0) {
    puVar10 = *(undefined8 **)(lVar9 + 0x10);
    goto LAB_004309fa;
  }
  pcVar7 = (char *)*puVar10;
  cVar2 = *pcVar7;
  while (cVar2 != '\0') {
    pcVar7 = pcVar7 + 1;
    cVar2 = *pcVar7;
  }
  pcVar8 = pcVar7;
  if ((uVar3 & 4) != 0) {
    do {
      pcVar8 = pcVar7 + 1;
      if (pcVar7[1] == '\0') break;
      pcVar7 = pcVar7 + 2;
      pcVar8 = pcVar7;
    } while (*pcVar7 != '\0');
  }
  puVar10 = (undefined8 *)
            sqlite3FindCollSeq_part_0(lVar9,*(undefined1 *)(lVar9 + 0x60),pcVar8 + 1,0);
  goto LAB_004309fa;
  while (piVar6 = piVar6 + 6, piVar4 != piVar6) {
LAB_00430980:
    param_2 = *(byte **)piVar6;
    if (((*(byte **)piVar6)[5] & 1) != 0) goto LAB_004308a0;
  }
LAB_0043093c:
  param_2 = pbVar12;
  if (pbVar12 == (byte *)0x0) {
    return (undefined8 *)0x0;
  }
  goto LAB_004308a0;
}

