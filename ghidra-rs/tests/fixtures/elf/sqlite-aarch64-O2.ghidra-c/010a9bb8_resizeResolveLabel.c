
void resizeResolveLabel(undefined8 *param_1,long param_2,int param_3)

{
  undefined4 uVar1;
  long lVar2;
  long lVar3;
  
  lVar3 = 10 - (long)*(int *)((long)param_1 + 0x44);
  lVar2 = sqlite3DbReallocOrFree(*param_1,param_1[10],lVar3 * 4);
  param_1[10] = lVar2;
  if (lVar2 == 0) {
    *(undefined4 *)(param_1 + 9) = 0;
  }
  else {
    uVar1 = *(undefined4 *)(param_2 + 0x98);
    *(int *)(param_1 + 9) = (int)lVar3;
    *(undefined4 *)(lVar2 + (long)param_3 * 4) = uVar1;
  }
  return;
}

