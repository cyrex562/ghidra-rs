
void _list_free(void *param_1)

{
  void *pvVar1;
  void *local_18;
  
  local_18 = param_1;
  while (local_18 != (void *)0x0) {
    pvVar1 = *(void **)((long)local_18 + 8);
    _free(local_18);
    local_18 = pvVar1;
  }
  return;
}

