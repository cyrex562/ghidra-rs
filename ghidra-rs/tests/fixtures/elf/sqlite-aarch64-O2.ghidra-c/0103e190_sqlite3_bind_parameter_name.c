
int * sqlite3_bind_parameter_name(long param_1,int param_2)

{
  int *piVar1;
  long lVar2;
  int iVar3;
  
  if ((param_1 != 0) && (lVar2 = *(long *)(param_1 + 0xb8), lVar2 != 0)) {
    iVar3 = 2;
    do {
      piVar1 = (int *)(lVar2 + (long)iVar3 * 4);
      if (*piVar1 == param_2) {
        return piVar1 + 2;
      }
      iVar3 = piVar1[1] + iVar3;
    } while (iVar3 < *(int *)(lVar2 + 4));
  }
  return (int *)0x0;
}

