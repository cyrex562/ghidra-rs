
void list_free(long param_1)

{
  long lVar1;
  long local_18;
  
  gp = &__global_pointer_;
  local_18 = param_1;
  while (local_18 != 0) {
    lVar1 = *(long *)(local_18 + 8);
    FUN_ram_01003020(local_18);
    local_18 = lVar1;
  }
  return;
}

