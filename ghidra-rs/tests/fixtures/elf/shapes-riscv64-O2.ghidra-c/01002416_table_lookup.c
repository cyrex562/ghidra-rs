
long table_lookup(ulong param_1)

{
  int iVar1;
  int iVar2;
  
  gp = &__global_pointer_;
  iVar1 = *(int *)(primes + (param_1 & 7) * 4);
  iVar2 = FUN_ram_01002910(names_rel + *(int *)(names_rel + (param_1 & 3) * 4));
  return (long)(iVar2 + iVar1);
}

