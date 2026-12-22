
void list_free(long param_1)

{
  while (param_1 != 0) {
    param_1 = *(long *)(param_1 + 8);
    FUN_ram_00100b24();
  }
  return;
}

