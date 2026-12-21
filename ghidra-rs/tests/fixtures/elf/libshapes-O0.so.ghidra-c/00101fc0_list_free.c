
void list_free(void *param_1)

{
  void *pvVar1;
  void *local_20;
  
  local_20 = param_1;
  while (local_20 != (void *)0x0) {
    pvVar1 = *(void **)((long)local_20 + 8);
    free(local_20);
    local_20 = pvVar1;
  }
  return;
}

