
int table_lookup(int i)

{
  int iVar1;
  size_t sVar2;
  
  iVar1 = primes[i & 7];
  sVar2 = strlen(&names_rel + *(int *)(&names_rel + (ulong)(i & 3) * 4));
  return iVar1 + (int)sVar2;
}

