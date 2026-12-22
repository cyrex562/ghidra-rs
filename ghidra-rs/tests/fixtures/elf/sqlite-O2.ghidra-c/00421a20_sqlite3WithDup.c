
int * sqlite3WithDup(undefined8 param_1,int *param_2)

{
  int *piVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  int *piVar4;
  int *piVar5;
  int iVar6;
  
  if ((param_2 == (int *)0x0) ||
     (piVar1 = (int *)sqlite3DbMallocZero(param_1,(long)(*param_2 + -1) * 0x30 + 0x40),
     piVar1 == (int *)0x0)) {
    return (int *)0x0;
  }
  iVar6 = *param_2;
  *piVar1 = iVar6;
  if (iVar6 < 1) {
    return piVar1;
  }
  iVar6 = 0;
  piVar4 = piVar1 + 4;
  piVar5 = param_2 + 4;
  do {
    iVar6 = iVar6 + 1;
    uVar2 = sqlite3SelectDup(param_1,*(undefined8 *)(piVar5 + 4),0);
    uVar3 = *(undefined8 *)(piVar5 + 2);
    *(undefined8 *)(piVar4 + 4) = uVar2;
    uVar2 = sqlite3ExprListDup(param_1,uVar3,0);
    uVar3 = *(undefined8 *)piVar5;
    *(undefined8 *)(piVar4 + 2) = uVar2;
    uVar3 = sqlite3DbStrDup(param_1,uVar3);
    *(undefined8 *)piVar4 = uVar3;
    piVar4 = piVar4 + 0xc;
    piVar5 = piVar5 + 0xc;
  } while (iVar6 < *param_2);
  return piVar1;
}

