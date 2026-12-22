
void enlargeAndAppend(long param_1,void *param_2,undefined4 param_3)

{
  int iVar1;
  
  iVar1 = sqlite3StrAccumEnlarge(param_1,param_3);
  if (0 < iVar1) {
    memcpy((void *)((ulong)*(uint *)(param_1 + 0x18) + *(long *)(param_1 + 8)),param_2,(long)iVar1);
    *(int *)(param_1 + 0x18) = *(int *)(param_1 + 0x18) + iVar1;
  }
  return;
}

