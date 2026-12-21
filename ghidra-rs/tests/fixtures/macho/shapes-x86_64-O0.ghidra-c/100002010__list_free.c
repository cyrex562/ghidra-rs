
void _list_free(void *param_1)

{
  void *pvVar1;
  void *local_10;
  
  local_10 = param_1;
  while (local_10 != (void *)0x0) {
    pvVar1 = *(void **)((long)local_10 + 8);
    _free(local_10);
    local_10 = pvVar1;
  }
  return;
}

