
long sqlite3_bind_parameter_name(long param_1,int param_2)

{
  long lVar1;
  int iVar2;
  long lVar3;
  
  if (param_1 != 0) {
    lVar1 = *(long *)(param_1 + 0xb8);
    if (lVar1 == 0) {
      return 0;
    }
    iVar2 = 2;
    do {
      lVar3 = (long)iVar2;
      if (param_2 == *(int *)(lVar1 + lVar3 * 4)) {
        return lVar1 + 8 + lVar3 * 4;
      }
      iVar2 = iVar2 + *(int *)(lVar1 + 4 + lVar3 * 4);
    } while (iVar2 < *(int *)(lVar1 + 4));
  }
  return 0;
}

