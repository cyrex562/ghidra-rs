
int _table_lookup(uint param_1)

{
  int iVar1;
  size_t sVar2;
  
  iVar1 = *(int *)(&_primes + (long)(int)(param_1 & 7) * 4);
  sVar2 = _strlen((&_names)[(int)(param_1 & 3)]);
  return iVar1 + (int)sVar2;
}

