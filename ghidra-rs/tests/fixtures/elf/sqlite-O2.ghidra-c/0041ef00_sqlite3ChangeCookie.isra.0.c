
void sqlite3ChangeCookie_isra_0(long param_1,long param_2,int param_3)

{
  undefined4 *puVar1;
  int iVar2;
  int iVar3;
  
  iVar2 = **(int **)((long)param_3 * 0x20 + *(long *)(param_1 + 0x20) + 0x18);
  iVar3 = *(int *)(param_2 + 0x98);
  if (iVar3 < *(int *)(param_2 + 0x9c)) {
    *(int *)(param_2 + 0x98) = iVar3 + 1;
    puVar1 = (undefined4 *)(*(long *)(param_2 + 0x90) + (long)iVar3 * 0x18);
    puVar1[3] = iVar2 + 1;
    *(undefined8 *)(puVar1 + 4) = 0;
    *puVar1 = 0x62;
    *(ulong *)(puVar1 + 1) = CONCAT44(1,param_3);
    return;
  }
  growOp3(param_2,0x62,param_3,1);
  return;
}

