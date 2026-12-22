
long table_lookup(ulong param_1)

{
  int iVar1;
  int iVar2;
  
  iVar1 = *(int *)(primes + (param_1 & 7) * 4);
  iVar2 = FUN_ram_01011fa0((&names)[param_1 & 3]);
  return (long)(iVar1 + iVar2);
}

