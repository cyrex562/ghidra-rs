
void computeJD_part_0(undefined1 (*param_1) [16])

{
  char cVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  long lVar5;
  
  if (param_1[2][10] == '\0') {
    lVar5 = 0xc0a4a922ce00;
    if (param_1[2][9] != '\0') {
LAB_0040bdd8:
      param_1[2] = (undefined1  [16])0x0;
      *param_1 = (undefined1  [16])0x0;
      param_1[2][0xe] = 1;
      param_1[1] = (undefined1  [16])0x0;
      return;
    }
    *(undefined8 *)*param_1 = 0xc0a4a922ce00;
    param_1[2][8] = 1;
    cVar1 = param_1[2][0xb];
  }
  else {
    iVar2 = *(int *)(*param_1 + 8);
    if ((0x3978 < iVar2 + 0x1269U) || (param_1[2][9] != '\0')) goto LAB_0040bdd8;
    iVar3 = *(int *)(*param_1 + 0xc);
    if (iVar3 < 3) {
      iVar3 = (uint)((iVar2 + 0x126b) * 0x8ead) / 100 + ((iVar3 + 0xd) * 0x4ab51) / 10000 +
              *(int *)param_1[1];
      iVar4 = (iVar2 + -1) / 400 - (iVar2 + -1) / 100;
    }
    else {
      iVar4 = (uint)((iVar3 + 1) * 0x4ab51) / 10000 + (uint)((iVar2 + 0x126c) * 0x8ead) / 100 +
              *(int *)param_1[1];
      iVar3 = iVar2 / 400 - iVar2 / 100;
    }
    param_1[2][8] = 1;
    lVar5 = (long)(((double)(iVar3 + 2 + iVar4) - 1524.5) * 86400000.0);
    *(long *)*param_1 = lVar5;
    cVar1 = param_1[2][0xb];
  }
  if (cVar1 != '\0') {
    lVar5 = (long)(*(int *)(param_1[1] + 4) * 3600000 + *(int *)(param_1[1] + 8) * 60000) +
            (long)(*(double *)param_1[2] * 1000.0) + lVar5;
    *(long *)*param_1 = lVar5;
    if (param_1[2][0xc] != '\0') {
      iVar2 = *(int *)(param_1[1] + 0xc);
      param_1[2][0xc] = 0;
      *(long *)*param_1 = lVar5 - iVar2 * 60000;
      *(undefined2 *)(param_1[2] + 10) = 0;
    }
  }
  return;
}

