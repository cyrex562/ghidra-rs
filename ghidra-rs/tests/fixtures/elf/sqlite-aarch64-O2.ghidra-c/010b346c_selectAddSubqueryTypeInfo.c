
void selectAddSubqueryTypeInfo(undefined8 *param_1,long param_2)

{
  int iVar1;
  long lVar2;
  long lVar3;
  undefined8 uVar4;
  int *piVar5;
  int iVar6;
  int *piVar7;
  
  if ((*(uint *)(param_2 + 4) >> 7 & 1) == 0) {
    piVar5 = *(int **)(param_2 + 0x28);
    *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | 0x80;
    iVar1 = *piVar5;
    if (0 < iVar1) {
      uVar4 = *param_1;
      iVar6 = 0;
      piVar7 = piVar5 + 2;
      do {
        if (((*(byte *)(*(long *)(piVar7 + 8) + 0x31) >> 6 & 1) != 0) &&
           (lVar3 = *(long *)(piVar7 + 10), *(long *)(piVar7 + 10) != 0)) {
          do {
            lVar2 = lVar3;
            lVar3 = *(long *)(lVar2 + 0x50);
          } while (lVar3 != 0);
          sqlite3SelectAddColumnTypeAndCollation(uVar4,*(long *)(piVar7 + 8),lVar2,0x40);
          iVar1 = *piVar5;
        }
        iVar6 = iVar6 + 1;
        piVar7 = piVar7 + 0x1c;
      } while (iVar6 < iVar1);
    }
  }
  return;
}

