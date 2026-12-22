
void selectAddSubqueryTypeInfo(undefined8 *param_1,long param_2)

{
  long *plVar1;
  int *piVar2;
  undefined8 uVar3;
  long lVar4;
  long lVar5;
  int *piVar6;
  int iVar7;
  
  if ((*(uint *)(param_2 + 4) & 0x80) != 0) {
    return;
  }
  piVar2 = *(int **)(param_2 + 0x28);
  *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | 0x80;
  if (0 < *piVar2) {
    uVar3 = *param_1;
    piVar6 = piVar2 + 2;
    iVar7 = 0;
    do {
      while ((plVar1 = (long *)(piVar6 + 8), (*(byte *)(*plVar1 + 0x31) & 0x40) != 0 &&
             (lVar4 = *(long *)(piVar6 + 10), *(long *)(piVar6 + 10) != 0))) {
        do {
          lVar5 = lVar4;
          lVar4 = *(long *)(lVar5 + 0x50);
        } while (lVar4 != 0);
        iVar7 = iVar7 + 1;
        piVar6 = piVar6 + 0x1c;
        sqlite3SelectAddColumnTypeAndCollation(uVar3,*plVar1,lVar5,0x40);
        if (*piVar2 <= iVar7) {
          return;
        }
      }
      iVar7 = iVar7 + 1;
      piVar6 = piVar6 + 0x1c;
    } while (iVar7 < *piVar2);
  }
  return;
}

