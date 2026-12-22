
long table_lookup(ulong param_1)

{
  int iVar1;
  usize uVar2;
  
  iVar1 = *(int *)(primes + (param_1 & 7) * 4);
  uVar2 = strlen((&names)[param_1 & 3]);
  return (long)(iVar1 + (int)uVar2);
}

