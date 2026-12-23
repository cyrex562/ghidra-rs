
int _table_lookup(uint param_1)

{
  size_t sVar1;
  
  sVar1 = _strlen((char *)((long)*(int *)((ulong)(param_1 & 3) * 4 + 0xe50) + 0xe50));
  return (int)sVar1 + *(int *)((ulong)(param_1 & 7) * 4 + 0xe30);
}

