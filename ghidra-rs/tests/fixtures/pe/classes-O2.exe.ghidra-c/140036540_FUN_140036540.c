
void * FUN_140036540(size_t param_1,size_t param_2)

{
  void *pvVar1;
  undefined1 (*pauVar2) [16];
  
  pvVar1 = calloc(param_1,param_2);
  if (pvVar1 == (void *)0x0) {
    pauVar2 = (undefined1 (*) [16])FUN_140036420(param_2 * param_1);
    if (pauVar2 != (undefined1 (*) [16])0x0) {
      pvVar1 = (void *)FUN_14000f280(pauVar2,0,param_2 * param_1);
      return pvVar1;
    }
    pvVar1 = (void *)0x0;
  }
  return pvVar1;
}

