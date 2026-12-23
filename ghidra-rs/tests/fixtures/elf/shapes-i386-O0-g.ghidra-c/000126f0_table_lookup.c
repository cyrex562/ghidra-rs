
/* WARNING: Unknown calling convention */

int table_lookup(int i)

{
  int iVar1;
  size_t sVar2;
  
  iVar1 = primes[i & 7];
  sVar2 = strlen(names[i & 3]);
  return iVar1 + sVar2;
}

