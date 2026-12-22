
/* WARNING: Removing unreachable block (ram,0x00481b80) */
/* WARNING: Removing unreachable block (ram,0x00481b90) */

undefined8 list_free(void *param_1)

{
  void *pvVar1;
  
  if (param_1 != (void *)0x0) {
    do {
      pvVar1 = *(void **)((longlong)param_1 + 8);
      free(param_1);
      param_1 = pvVar1;
    } while (pvVar1 != (void *)0x0);
  }
  return 0;
}

