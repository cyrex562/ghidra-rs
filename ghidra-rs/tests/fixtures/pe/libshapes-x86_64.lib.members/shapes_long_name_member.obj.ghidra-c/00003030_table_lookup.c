
int table_lookup(uint param_1)

{
  size_t sVar1;
  
  sVar1 = strlen(&names_rel + *(int *)(&names_rel + (ulonglong)(param_1 & 3) * 4));
  return sVar1 + *(int *)(&primes + (ulonglong)(param_1 & 7) * 4);
}

