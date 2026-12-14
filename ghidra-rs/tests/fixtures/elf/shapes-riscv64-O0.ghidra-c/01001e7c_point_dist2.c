
long point_dist2(undefined8 param_1,undefined8 param_2)

{
  int iVar1;
  int iVar2;
  
  gp = &__global_pointer_;
  iVar1 = (int)param_1 - (int)param_2;
  iVar2 = (int)((ulong)param_1 >> 0x20) - (int)((ulong)param_2 >> 0x20);
  return (long)(iVar1 * iVar1 + iVar2 * iVar2);
}

