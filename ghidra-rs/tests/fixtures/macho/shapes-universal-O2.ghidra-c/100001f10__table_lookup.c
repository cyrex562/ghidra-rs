
int _table_lookup(uint param_1)

{
  size_t sVar1;
  
  sVar1 = _strlen(&_names_rel + *(int *)(&_names_rel + (ulong)(param_1 & 3) * 4));
  return (int)sVar1 + *(int *)(&_primes + (ulong)(param_1 & 7) * 4);
}

