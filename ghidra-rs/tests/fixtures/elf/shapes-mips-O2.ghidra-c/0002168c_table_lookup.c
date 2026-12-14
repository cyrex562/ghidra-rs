
int table_lookup(uint param_1)

{
  usize uVar1;
  int iVar2;
  
  iVar2 = *(int *)(primes + (param_1 & 7) * 4);
  uVar1 = strlen((&names)[param_1 & 3]);
  return uVar1 + iVar2;
}

