
int table_lookup(uint param_1)

{
  size_t sVar1;
  int iVar2;
  
  iVar2 = *(int *)(&primes + (param_1 & 7) * 4);
  sVar1 = strlen(*(char **)(&names + (param_1 & 3) * 4));
  return sVar1 + iVar2;
}

