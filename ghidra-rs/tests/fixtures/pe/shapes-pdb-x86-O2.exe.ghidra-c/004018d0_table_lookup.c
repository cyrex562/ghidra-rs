
int __cdecl table_lookup(int param_1)

{
  uint uVar1;
  
  uVar1 = strlen(names[param_1 & 3]);
  return uVar1 + primes[param_1 & 7];
}

