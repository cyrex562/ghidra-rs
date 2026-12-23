
undefined8 FUN_140099cc0(undefined8 *param_1,byte *param_2)

{
  int *piVar1;
  byte bVar2;
  int iVar3;
  uint uVar4;
  longlong *plVar5;
  longlong *plVar6;
  bool bVar7;
  char cVar8;
  undefined7 extraout_var;
  char *pcVar9;
  int *piVar10;
  longlong lVar11;
  short sVar12;
  longlong lVar13;
  
  plVar5 = (longlong *)*param_1;
  plVar6 = (longlong *)param_1[5];
  bVar2 = *param_2;
  if (plVar6[4] != 0) {
    if (bVar2 != 0xa6) {
      return 0;
    }
    iVar3 = *(int *)plVar6[1];
    lVar11 = 0;
    if (0 < (longlong)iVar3) {
      piVar10 = (int *)plVar6[1] + 0x13;
      lVar11 = 0;
      while (*(int *)(param_2 + 0x2c) != *piVar10) {
        lVar11 = lVar11 + 1;
        piVar10 = piVar10 + 0x1c;
        if (iVar3 == lVar11) {
          return 0;
        }
      }
    }
    if ((int)lVar11 == iVar3) {
      return 0;
    }
  }
  if (1 < bVar2 - 0xa6) {
    if (bVar2 != 0xab) {
      return 0;
    }
    if ((param_2[7] & 1) == 0) {
      return 0;
    }
    lVar11 = *plVar6;
    if (lVar11 != 0) {
      do {
        if (*(longlong *)(param_2 + 0x40) == lVar11) {
          return 1;
        }
        lVar11 = *(longlong *)(lVar11 + 0x40);
      } while (lVar11 != 0);
    }
  }
  lVar11 = *plVar5;
  if (*(char *)(lVar11 + 99) != '\0') {
    return 2;
  }
  piVar10 = (int *)plVar6[2];
  if ((piVar10 != (int *)0x0) && (0 < *piVar10)) {
    lVar13 = 8;
    lVar11 = 0;
    do {
      cVar8 = FUN_14007c680((longlong *)0x0,*(byte **)((longlong)piVar10 + lVar13),param_2,
                            0xffffffff);
      piVar10 = (int *)plVar6[2];
      if ((int)CONCAT71(extraout_var,cVar8) == 0) {
        bVar7 = false;
        goto LAB_140099e6c;
      }
      lVar11 = lVar11 + 1;
      lVar13 = lVar13 + 0x20;
    } while (lVar11 < *piVar10);
    lVar11 = *plVar5;
  }
  pcVar9 = FUN_14007fd20(lVar11,(char *)param_2,0,(undefined8 *)0x0);
  if ((pcVar9 != (char *)0x0) && (*pcVar9 == -0x59)) {
    *pcVar9 = -0x55;
  }
  piVar10 = (int *)plVar6[2];
  if (piVar10 == (int *)0x0) {
    piVar10 = (int *)FUN_1400b0080(*plVar5,pcVar9);
  }
  else {
    iVar3 = *piVar10;
    lVar11 = (longlong)iVar3;
    if (iVar3 < piVar10[1]) {
      *piVar10 = iVar3 + 1;
      piVar1 = piVar10 + lVar11 * 8 + 4;
      piVar1[0] = 0;
      piVar1[1] = 0;
      piVar1[2] = 0;
      piVar1[3] = 0;
      (piVar10 + lVar11 * 8 + 8)[0] = 0;
      (piVar10 + lVar11 * 8 + 8)[1] = 0;
      *(char **)(piVar10 + lVar11 * 8 + 2) = pcVar9;
    }
    else {
      piVar10 = FUN_1400b0150(*plVar5,piVar10,pcVar9);
    }
  }
  plVar6[2] = (longlong)piVar10;
  lVar11 = 0xffffffff;
  bVar7 = true;
LAB_140099e6c:
  sVar12 = (short)lVar11;
  if (piVar10 != (int *)0x0) {
    uVar4 = *(uint *)(param_2 + 4);
    *(uint *)(param_2 + 4) = uVar4 | 0x8000000;
    FUN_14004fd70(*plVar5,(char *)param_2);
    param_2[0] = 0;
    param_2[1] = 0;
    param_2[2] = 0;
    param_2[3] = 0;
    param_2[4] = 0;
    param_2[5] = 0;
    param_2[6] = 0;
    param_2[7] = 0;
    param_2[8] = 0;
    param_2[9] = 0;
    param_2[10] = 0;
    param_2[0xb] = 0;
    param_2[0xc] = 0;
    param_2[0xd] = 0;
    param_2[0xe] = 0;
    param_2[0xf] = 0;
    param_2[0x30] = 0;
    param_2[0x31] = 0;
    param_2[0x32] = 0;
    param_2[0x33] = 0;
    param_2[0x34] = 0;
    param_2[0x35] = 0;
    param_2[0x36] = 0;
    param_2[0x37] = 0;
    param_2[0x38] = 0;
    param_2[0x39] = 0;
    param_2[0x3a] = 0;
    param_2[0x3b] = 0;
    param_2[0x3c] = 0;
    param_2[0x3d] = 0;
    param_2[0x3e] = 0;
    param_2[0x3f] = 0;
    param_2[0x20] = 0;
    param_2[0x21] = 0;
    param_2[0x22] = 0;
    param_2[0x23] = 0;
    param_2[0x24] = 0;
    param_2[0x25] = 0;
    param_2[0x26] = 0;
    param_2[0x27] = 0;
    param_2[0x28] = 0;
    param_2[0x29] = 0;
    param_2[0x2a] = 0;
    param_2[0x2b] = 0;
    param_2[0x2c] = 0;
    param_2[0x2d] = 0;
    param_2[0x2e] = 0;
    param_2[0x2f] = 0;
    param_2[0x10] = 0;
    param_2[0x11] = 0;
    param_2[0x12] = 0;
    param_2[0x13] = 0;
    param_2[0x14] = 0;
    param_2[0x15] = 0;
    param_2[0x16] = 0;
    param_2[0x17] = 0;
    param_2[0x18] = 0;
    param_2[0x19] = 0;
    param_2[0x1a] = 0;
    param_2[0x1b] = 0;
    param_2[0x1c] = 0;
    param_2[0x1d] = 0;
    param_2[0x1e] = 0;
    param_2[0x1f] = 0;
    param_2[0x40] = 0;
    param_2[0x41] = 0;
    param_2[0x42] = 0;
    param_2[0x43] = 0;
    param_2[0x44] = 0;
    param_2[0x45] = 0;
    param_2[0x46] = 0;
    param_2[0x47] = 0;
    *param_2 = 0xa6;
    if (bVar7) {
      sVar12 = (short)*(undefined4 *)plVar6[2] + -1;
    }
    *(short *)(param_2 + 0x30) = sVar12;
    *(undefined4 *)(param_2 + 0x2c) = *(undefined4 *)(*plVar6 + 0x58);
    *(longlong *)(param_2 + 0x40) = plVar6[3];
    *(uint *)(param_2 + 4) = uVar4 & 0x100;
  }
  if (*(char *)(*plVar5 + 99) == '\0') {
    return 0;
  }
  return 2;
}

