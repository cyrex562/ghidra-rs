
void sqlite3SrcListAssignCursors(long param_1,int *param_2)

{
  int iVar1;
  int *piVar2;
  int iVar3;
  
  if ((param_2 == (int *)0x0) || (*param_2 < 1)) {
    return;
  }
  iVar3 = 0;
  piVar2 = param_2 + 2;
  do {
    if (piVar2[0x10] < 0) {
      iVar1 = *(int *)(param_1 + 0x34);
      *(int *)(param_1 + 0x34) = iVar1 + 1;
      piVar2[0x10] = iVar1;
      if (*(long *)(piVar2 + 10) != 0) {
        sqlite3SrcListAssignCursors(param_1,*(undefined8 *)(*(long *)(piVar2 + 10) + 0x28));
      }
    }
    iVar3 = iVar3 + 1;
    piVar2 = piVar2 + 0x1c;
  } while (iVar3 < *param_2);
  return;
}

