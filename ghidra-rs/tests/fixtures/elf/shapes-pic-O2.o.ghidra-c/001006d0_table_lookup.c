
int table_lookup(uint param_1)

{
  size_t sVar1;
  
  sVar1 = strlen((&names)[param_1 & 3]);
  return (int)sVar1 + *(int *)(primes + (ulong)(param_1 & 7) * 4);
}

