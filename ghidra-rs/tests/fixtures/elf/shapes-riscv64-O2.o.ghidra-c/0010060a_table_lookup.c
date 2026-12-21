
long table_lookup(ulong param_1)

{
  int iVar1;
  size_t sVar2;
  
  iVar1 = *(int *)(primes + (param_1 & 7) * 4);
  sVar2 = strlen(names_rel + *(int *)(names_rel + (param_1 & 3) * 4));
  return (long)((int)sVar2 + iVar1);
}

