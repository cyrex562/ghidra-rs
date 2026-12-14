
void copy_upper(long param_1,long param_2)

{
  char cVar1;
  ulong uVar2;
  ulong local_30;
  
  gp = &__global_pointer_;
  uVar2 = FUN_ram_01002fe0(param_2);
  for (local_30 = 0; local_30 <= uVar2; local_30 = local_30 + 1) {
    if ((*(byte *)(param_2 + local_30) < 0x61) || (0x7a < *(byte *)(param_2 + local_30))) {
      cVar1 = *(char *)(param_2 + local_30);
    }
    else {
      cVar1 = *(char *)(param_2 + local_30) + -0x20;
    }
    *(char *)(param_1 + local_30) = cVar1;
  }
  return;
}

