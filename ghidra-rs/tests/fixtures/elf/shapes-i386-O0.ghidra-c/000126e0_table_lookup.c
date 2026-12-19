
int table_lookup(uint param_1)

{
  int iVar1;
  size_t sVar2;
  
  iVar1 = *(int *)(primes + (param_1 & 7) * 4);
  sVar2 = strlen((&names)[param_1 & 3]);
  return iVar1 + sVar2;
}

