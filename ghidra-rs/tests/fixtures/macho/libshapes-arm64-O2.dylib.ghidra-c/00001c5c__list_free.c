
void _list_free(void *param_1)

{
  void *pvVar1;
  
  while (param_1 != (void *)0x0) {
    pvVar1 = *(void **)((long)param_1 + 8);
    _free(param_1);
    param_1 = pvVar1;
  }
  return;
}

