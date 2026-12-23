
/* table_lookup */

int __cdecl table_lookup(uint param_1)

{
  size_t sVar1;
  
  sVar1 = _strlen(*(char **)(&_names + (param_1 & 3) * 4));
  return sVar1 + *(int *)(&_primes + (param_1 & 7) * 4);
}

