
void sqlite3_str_append(long param_1,void *param_2,int param_3)

{
  uint uVar1;
  uint uVar2;
  
  uVar1 = *(uint *)(param_1 + 0x18);
  uVar2 = param_3 + uVar1;
  if (*(uint *)(param_1 + 0x10) <= uVar2) {
    enlargeAndAppend();
    return;
  }
  if (param_3 == 0) {
    return;
  }
  *(uint *)(param_1 + 0x18) = uVar2;
  memcpy((void *)((ulong)uVar1 + *(long *)(param_1 + 8)),param_2,(long)param_3);
  return;
}

