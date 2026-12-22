
void addModuleArgument(long *param_1,undefined8 *param_2,long param_3)

{
  long *plVar1;
  int iVar2;
  long lVar3;
  long lVar4;
  
  iVar2 = *(int *)(param_2 + 8);
  lVar3 = *param_1;
  if (*(int *)(lVar3 + 0x90) <= iVar2 + 3) {
    sqlite3ErrorMsg(param_1,"too many columns on %s",*param_2);
  }
  lVar4 = sqlite3DbRealloc(lVar3,param_2[9],(long)(iVar2 + 2) << 3);
  if (lVar4 == 0) {
    if (param_3 != 0) {
      sqlite3DbFreeNN(lVar3,param_3);
      return;
    }
  }
  else {
    iVar2 = *(int *)(param_2 + 8);
    *(int *)(param_2 + 8) = iVar2 + 1;
    plVar1 = (long *)(lVar4 + (long)iVar2 * 8);
    *plVar1 = param_3;
    plVar1[1] = 0;
    param_2[9] = lVar4;
  }
  return;
}

