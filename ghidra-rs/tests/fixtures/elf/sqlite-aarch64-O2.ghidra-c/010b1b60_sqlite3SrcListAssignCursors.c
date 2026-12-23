
void sqlite3SrcListAssignCursors(long param_1,int *param_2)

{
  int iVar1;
  int iVar2;
  long lVar3;
  int iVar4;
  int *piVar5;
  
  if ((param_2 != (int *)0x0) && (iVar2 = *param_2, 0 < iVar2)) {
    iVar4 = 0;
    piVar5 = param_2 + 0x12;
    do {
      if (*piVar5 < 0) {
        iVar1 = *(int *)(param_1 + 0x34);
        lVar3 = *(long *)(piVar5 + -6);
        *piVar5 = iVar1;
        *(int *)(param_1 + 0x34) = iVar1 + 1;
        if (lVar3 != 0) {
          sqlite3SrcListAssignCursors(param_1,*(undefined8 *)(lVar3 + 0x28));
          iVar2 = *param_2;
        }
      }
      iVar4 = iVar4 + 1;
      piVar5 = piVar5 + 0x1c;
    } while (iVar4 < iVar2);
  }
  return;
}

