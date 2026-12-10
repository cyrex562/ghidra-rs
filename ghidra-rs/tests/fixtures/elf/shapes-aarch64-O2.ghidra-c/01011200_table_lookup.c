
int table_lookup(uint param_1)

{
  int iVar1;
  size_t sVar2;
  
  iVar1 = *(int *)(&primes + (ulong)(param_1 & 7) * 4);
  sVar2 = strlen(&names_rel + *(int *)(&names_rel + (ulong)(param_1 & 3) * 4));
  return iVar1 + (int)sVar2;
}

