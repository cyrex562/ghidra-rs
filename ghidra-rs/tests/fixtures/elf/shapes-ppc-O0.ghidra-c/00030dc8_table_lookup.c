
int table_lookup(uint param_1)

{
  int iVar1;
  usize uVar2;
  
  iVar1 = *(int *)(primes + (param_1 & 7) * 4);
  uVar2 = strlen((&names)[param_1 & 3]);
  return iVar1 + uVar2;
}

