
void copy_upper(char *param_1,char *param_2)

{
  long lVar1;
  char *pcVar2;
  
  gp = &__global_pointer_;
  lVar1 = FUN_ram_01002910(param_2);
  pcVar2 = param_1 + (ulong)(lVar1 + 1 == 0) + lVar1 + 1;
  do {
    *param_1 = *param_2 + (-((byte)(*param_2 + 0x9fU) < 0x1a) & 0xe0U);
    param_1 = param_1 + 1;
    param_2 = param_2 + 1;
  } while (param_1 != pcVar2);
  return;
}

