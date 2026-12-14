
long catalog_find(undefined8 param_1)

{
  long lVar1;
  int local_24;
  int local_14;
  
  gp = &__global_pointer_;
  local_24 = 0;
  do {
    if (2 < local_24) {
      local_14 = -1;
LAB_ram_01002086:
      return (long)local_14;
    }
    lVar1 = FUN_ram_01002fd0(&catalog + (long)local_24 * 0x18,param_1);
    if (lVar1 == 0) {
      local_14 = local_24;
      goto LAB_ram_01002086;
    }
    local_24 = local_24 + 1;
  } while( true );
}

