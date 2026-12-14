
undefined4 list_free(void *param_1)

{
  void *pvVar1;
  void *local_c;
  
  local_c = param_1;
  while (local_c != (void *)0x0) {
    pvVar1 = *(void **)((int)local_c + 4);
    free(local_c);
    local_c = pvVar1;
  }
  return 0;
}

