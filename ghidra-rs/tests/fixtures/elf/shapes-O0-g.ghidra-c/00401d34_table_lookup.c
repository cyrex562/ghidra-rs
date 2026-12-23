
int table_lookup(int i)

{
  int iVar1;
  size_t sVar2;
  int i_local;
  
  iVar1 = primes[(int)(i & 7)];
  sVar2 = strlen(names[(int)(i & 3)]);
  return (int)sVar2 + iVar1;
}

