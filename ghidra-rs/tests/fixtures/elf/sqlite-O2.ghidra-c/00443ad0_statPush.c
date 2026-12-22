
void statPush(long *param_1,undefined8 param_2,undefined8 *param_3)

{
  int *piVar1;
  ulong *puVar2;
  uint uVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  uint uVar7;
  int iVar8;
  int *piVar9;
  int *piVar10;
  long lVar11;
  
  lVar4 = sqlite3_value_blob(*param_3);
  uVar3 = sqlite3VdbeIntValue(param_3[1]);
  if (*(int *)(lVar4 + 0xc) == 0) {
    iVar8 = 0;
    if (*(int *)(lVar4 + 0x14) < 1) goto LAB_00443b97;
    lVar11 = *(long *)(lVar4 + 0x20);
    lVar6 = 0;
    do {
      *(undefined4 *)(lVar11 + lVar6 * 4) = 1;
      lVar6 = lVar6 + 1;
    } while ((int)lVar6 < *(int *)(lVar4 + 0x14));
  }
  else {
    if (0 < (int)uVar3) {
      piVar1 = *(int **)(lVar4 + 0x20);
      if (uVar3 - 1 < 3) {
        uVar7 = 0;
      }
      else {
        piVar9 = piVar1;
        do {
          piVar10 = piVar9 + 4;
          *piVar9 = *piVar9 + 1;
          piVar9[1] = piVar9[1] + 1;
          piVar9[2] = piVar9[2] + 1;
          piVar9[3] = piVar9[3] + 1;
          piVar9 = piVar10;
        } while (piVar10 != piVar1 + (ulong)(uVar3 >> 2) * 4);
        if ((uVar3 & 3) == 0) goto LAB_00443b6d;
        uVar7 = uVar3 & 0xfffffffc;
      }
      lVar11 = (long)(int)uVar7;
      do {
        piVar1[lVar11] = piVar1[lVar11] + 1;
        lVar11 = lVar11 + 1;
      } while ((int)lVar11 < (int)uVar3);
    }
LAB_00443b6d:
    if ((int)uVar3 < *(int *)(lVar4 + 0x14)) {
      lVar11 = *(long *)(lVar4 + 0x28);
      lVar6 = *(long *)(lVar4 + 0x20);
      lVar5 = (long)(int)uVar3;
      do {
        piVar1 = (int *)(lVar11 + lVar5 * 4);
        *piVar1 = *piVar1 + 1;
        *(undefined4 *)(lVar6 + lVar5 * 4) = 1;
        lVar5 = lVar5 + 1;
      } while ((int)lVar5 < *(int *)(lVar4 + 0x14));
    }
  }
  iVar8 = *(int *)(lVar4 + 0xc);
LAB_00443b97:
  *(uint *)(lVar4 + 0xc) = iVar8 + 1U;
  if ((*(int *)(lVar4 + 0x10) == 0) ||
     (iVar8 + 1U <= (*(byte *)(lVar4 + 0x1c) + 1) * *(int *)(lVar4 + 0x10))) {
    return;
  }
  *(byte *)(lVar4 + 0x1c) = *(byte *)(lVar4 + 0x1c) + 1;
  puVar2 = (ulong *)*param_1;
  if ((*(byte *)((long)puVar2 + 9) & 0x24) == 0) {
    *puVar2 = (ulong)(**(int **)(lVar4 + 0x28) != 0);
    *(undefined2 *)(puVar2 + 1) = 4;
    return;
  }
  vdbeReleaseAndSetInt64();
  return;
}

