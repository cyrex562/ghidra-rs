
void _list_free(void *param_1)

{
  void *pvVar1;
  
                    /* local function entry for global function list_free at {@address 00100ef0} */
  if (param_1 == (void *)0x0) {
    return;
  }
  do {
    pvVar1 = *(void **)((long)param_1 + 8);
    free(param_1);
    param_1 = pvVar1;
  } while (pvVar1 != (void *)0x0);
  return;
}

