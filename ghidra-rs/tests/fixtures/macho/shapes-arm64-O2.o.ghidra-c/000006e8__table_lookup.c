
int _table_lookup(uint param_1)

{
  int iVar1;
  size_t sVar2;
  
  iVar1 = *(int *)((ulong)(param_1 & 7) * 4 + 3000);
  sVar2 = _strlen(*(char **)((ulong)(param_1 & 3) * 8 + 0xb98));
  return iVar1 + (int)sVar2;
}

