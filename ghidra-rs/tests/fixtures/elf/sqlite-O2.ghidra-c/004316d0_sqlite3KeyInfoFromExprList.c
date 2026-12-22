
long sqlite3KeyInfoFromExprList(long *param_1,int *param_2,int param_3,int param_4)

{
  int iVar1;
  long lVar2;
  long lVar3;
  ulong uVar4;
  int *piVar5;
  ulong uVar6;
  
  iVar1 = *param_2;
  uVar6 = (ulong)(uint)(iVar1 - param_3);
  lVar2 = sqlite3KeyInfoAlloc(*param_1,uVar6,param_4 + 1);
  if ((lVar2 != 0) && (param_3 < iVar1)) {
    uVar4 = 0;
    piVar5 = param_2 + (long)param_3 * 6 + 2;
    do {
      lVar3 = sqlite3ExprCollSeq(param_1,*(undefined8 *)piVar5);
      if (lVar3 == 0) {
        lVar3 = *(long *)(*param_1 + 0x10);
      }
      *(long *)(lVar2 + 0x20 + uVar4 * 8) = lVar3;
      *(char *)(*(long *)(lVar2 + 0x18) + uVar4) = (char)piVar5[4];
      uVar4 = uVar4 + 1;
      piVar5 = piVar5 + 6;
    } while (uVar4 != uVar6);
  }
  return lVar2;
}

