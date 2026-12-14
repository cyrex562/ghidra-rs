
long table_lookup(uint param_1)

{
  int iVar1;
  int iVar2;
  
  gp = &__global_pointer_;
  iVar1 = *(int *)(primes + ((ulong)param_1 & 7) * 4);
  iVar2 = FUN_ram_01002fe0((&names)[(ulong)param_1 & 3]);
  return (long)(iVar1 + iVar2);
}

