
void list_free(long param_1)

{
  gp = &__global_pointer_;
  while (param_1 != 0) {
    param_1 = *(long *)(param_1 + 8);
    FUN_ram_01002940();
  }
  return;
}

