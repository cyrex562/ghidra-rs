
/* WARNING: Unknown calling convention */

int table_lookup(int i)

{
  size_t sVar1;
  
  sVar1 = strlen(names[i & 3]);
  return sVar1 + primes[i & 7];
}

