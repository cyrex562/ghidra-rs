
undefined8 selectWindowRewriteExprCb(undefined8 *param_1,byte *param_2)

{
  undefined4 uVar1;
  uint uVar2;
  bool bVar3;
  int iVar4;
  long lVar5;
  char *pcVar6;
  undefined8 uVar7;
  int *piVar8;
  uint uVar9;
  ulong uVar10;
  uint *puVar11;
  long *plVar12;
  long *plVar13;
  short sVar14;
  long lVar15;
  
  plVar13 = (long *)param_1[5];
  plVar12 = (long *)*param_1;
  uVar9 = (uint)*param_2;
  if (plVar13[4] == 0) {
LAB_010c1bc0:
    if (1 < uVar9 - 0xa6) {
      if ((uVar9 != 0xab) || ((param_2[7] & 1) == 0)) goto LAB_010c1d58;
      lVar5 = *plVar13;
      if (lVar5 != 0) {
        do {
          if (*(long *)(param_2 + 0x40) == lVar5) {
            return 1;
          }
          lVar5 = *(long *)(lVar5 + 0x40);
        } while (lVar5 != 0);
      }
    }
    lVar5 = *plVar12;
    if (*(char *)(lVar5 + 99) == '\0') {
      piVar8 = (int *)plVar13[2];
      if ((piVar8 != (int *)0x0) && (0 < *piVar8)) {
        lVar5 = 0;
        lVar15 = 8;
        do {
          iVar4 = sqlite3ExprCompare(0,*(undefined8 *)((long)piVar8 + lVar15),param_2,0xffffffff);
          piVar8 = (int *)plVar13[2];
          if (iVar4 == 0) {
            bVar3 = false;
            goto joined_r0x010c1d74;
          }
          lVar5 = lVar5 + 1;
          lVar15 = lVar15 + 0x18;
        } while (lVar5 < *piVar8);
        lVar5 = *plVar12;
      }
      pcVar6 = (char *)exprDup(lVar5,param_2,0,0);
      if ((pcVar6 != (char *)0x0) && (*pcVar6 == -0x59)) {
        *pcVar6 = -0x55;
      }
      piVar8 = (int *)plVar13[2];
      if (piVar8 == (int *)0x0) {
        piVar8 = (int *)sqlite3ExprListAppendNew(*plVar12,pcVar6);
      }
      else {
        iVar4 = *piVar8;
        if (iVar4 < piVar8[1]) {
          *piVar8 = iVar4 + 1;
          (piVar8 + (long)iVar4 * 6 + 4)[0] = 0;
          (piVar8 + (long)iVar4 * 6 + 4)[1] = 0;
          (piVar8 + (long)iVar4 * 6 + 6)[0] = 0;
          (piVar8 + (long)iVar4 * 6 + 6)[1] = 0;
          *(char **)(piVar8 + (long)iVar4 * 6 + 2) = pcVar6;
        }
        else {
          piVar8 = (int *)sqlite3ExprListAppendGrow(*plVar12);
        }
      }
      plVar13[2] = (long)piVar8;
      lVar5 = 0xffffffff;
      bVar3 = true;
joined_r0x010c1d74:
      if (piVar8 != (int *)0x0) {
        sVar14 = (short)lVar5;
        uVar9 = *(uint *)(param_2 + 4);
        lVar5 = *plVar12;
        *(uint *)(param_2 + 4) = uVar9 | 0x8000000;
        sqlite3ExprDeleteNN(lVar5,param_2);
        param_2[0x40] = 0;
        param_2[0x41] = 0;
        param_2[0x42] = 0;
        param_2[0x43] = 0;
        param_2[0x44] = 0;
        param_2[0x45] = 0;
        param_2[0x46] = 0;
        param_2[0x47] = 0;
        param_2[8] = 0;
        param_2[9] = 0;
        param_2[10] = 0;
        param_2[0xb] = 0;
        param_2[0xc] = 0;
        param_2[0xd] = 0;
        param_2[0xe] = 0;
        param_2[0xf] = 0;
        param_2[0] = 0;
        param_2[1] = 0;
        param_2[2] = 0;
        param_2[3] = 0;
        param_2[4] = 0;
        param_2[5] = 0;
        param_2[6] = 0;
        param_2[7] = 0;
        param_2[0x18] = 0;
        param_2[0x19] = 0;
        param_2[0x1a] = 0;
        param_2[0x1b] = 0;
        param_2[0x1c] = 0;
        param_2[0x1d] = 0;
        param_2[0x1e] = 0;
        param_2[0x1f] = 0;
        param_2[0x10] = 0;
        param_2[0x11] = 0;
        param_2[0x12] = 0;
        param_2[0x13] = 0;
        param_2[0x14] = 0;
        param_2[0x15] = 0;
        param_2[0x16] = 0;
        param_2[0x17] = 0;
        param_2[0x28] = 0;
        param_2[0x29] = 0;
        param_2[0x2a] = 0;
        param_2[0x2b] = 0;
        param_2[0x2c] = 0;
        param_2[0x2d] = 0;
        param_2[0x2e] = 0;
        param_2[0x2f] = 0;
        param_2[0x20] = 0;
        param_2[0x21] = 0;
        param_2[0x22] = 0;
        param_2[0x23] = 0;
        param_2[0x24] = 0;
        param_2[0x25] = 0;
        param_2[0x26] = 0;
        param_2[0x27] = 0;
        param_2[0x38] = 0;
        param_2[0x39] = 0;
        param_2[0x3a] = 0;
        param_2[0x3b] = 0;
        param_2[0x3c] = 0;
        param_2[0x3d] = 0;
        param_2[0x3e] = 0;
        param_2[0x3f] = 0;
        param_2[0x30] = 0;
        param_2[0x31] = 0;
        param_2[0x32] = 0;
        param_2[0x33] = 0;
        param_2[0x34] = 0;
        param_2[0x35] = 0;
        param_2[0x36] = 0;
        param_2[0x37] = 0;
        *param_2 = 0xa6;
        if (bVar3) {
          sVar14 = (short)*(undefined4 *)plVar13[2] + -1;
        }
        lVar5 = *plVar13;
        lVar15 = plVar13[3];
        *(short *)(param_2 + 0x30) = sVar14;
        *(uint *)(param_2 + 4) = uVar9 & 0x100;
        uVar1 = *(undefined4 *)(lVar5 + 0x58);
        *(long *)(param_2 + 0x40) = lVar15;
        *(undefined4 *)(param_2 + 0x2c) = uVar1;
      }
      if (*(char *)(*plVar12 + 99) == '\0') goto LAB_010c1d58;
    }
    uVar7 = 2;
  }
  else {
    if (uVar9 == 0xa6) {
      uVar2 = *(uint *)plVar13[1];
      if ((int)uVar2 < 1) {
        uVar10 = 0;
LAB_010c1bb8:
        if ((uint)uVar10 != uVar2) goto LAB_010c1bc0;
      }
      else {
        uVar10 = 0;
        puVar11 = (uint *)plVar13[1] + 0x12;
        do {
          if (*(uint *)(param_2 + 0x2c) == *puVar11) goto LAB_010c1bb8;
          uVar10 = uVar10 + 1;
          puVar11 = puVar11 + 0x1c;
        } while (uVar2 != uVar10);
      }
    }
LAB_010c1d58:
    uVar7 = 0;
  }
  return uVar7;
}

