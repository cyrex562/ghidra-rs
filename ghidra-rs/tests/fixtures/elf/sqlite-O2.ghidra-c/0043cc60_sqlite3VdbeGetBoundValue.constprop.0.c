
long sqlite3VdbeGetBoundValue_constprop_0(undefined8 *param_1,int param_2)

{
  undefined8 uVar1;
  long lVar2;
  long lVar3;
  
  if (param_1 == (undefined8 *)0x0) {
    return 0;
  }
  lVar3 = ((long)param_2 + -1) * 0x38 + param_1[0x11];
  if ((*(byte *)(lVar3 + 8) & 1) != 0) {
    return 0;
  }
  uVar1 = *param_1;
  lVar2 = sqlite3DbMallocZero(uVar1,0x38);
  if (lVar2 != 0) {
    *(undefined2 *)(lVar2 + 8) = 1;
    *(undefined8 *)(lVar2 + 0x28) = uVar1;
    sqlite3VdbeMemCopy(lVar2,lVar3);
    applyAffinity(lVar2,0x41,1);
  }
  return lVar2;
}

