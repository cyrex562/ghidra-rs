
void ntileValueFunc(undefined8 *param_1)

{
  long *plVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  int iVar6;
  long lVar7;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    plVar1 = (long *)createAggContext(param_1,0x18);
  }
  else {
    plVar1 = *(long **)(param_1[2] + 0x10);
  }
  if (plVar1 == (long *)0x0) {
    return;
  }
  lVar4 = plVar1[1];
  if (lVar4 < 1) {
    return;
  }
  lVar5 = *plVar1;
  lVar3 = lVar5 % lVar4;
  lVar2 = plVar1[2];
  plVar1 = (long *)*param_1;
  iVar6 = (int)(lVar5 / lVar4);
  lVar7 = lVar2;
  if (iVar6 != 0) {
    lVar7 = (long)iVar6;
    lVar3 = (long)(iVar6 + 1);
    lVar5 = lVar5 - lVar4 * lVar7;
    lVar4 = lVar3 * lVar5;
    if (lVar4 <= lVar2) {
      lVar2 = lVar2 - lVar4;
      lVar3 = lVar2 % lVar7;
      lVar7 = lVar5 + 1 + lVar2 / lVar7;
      goto joined_r0x0041a6d1;
    }
    lVar7 = lVar2 / lVar3;
    lVar3 = lVar2 % lVar3;
  }
  lVar7 = lVar7 + 1;
joined_r0x0041a6d1:
  if ((*(ushort *)(plVar1 + 1) & 0x2400) == 0) {
    *plVar1 = lVar7;
    *(undefined2 *)(plVar1 + 1) = 4;
    return;
  }
  vdbeReleaseAndSetInt64(plVar1,lVar7,lVar3);
  return;
}

