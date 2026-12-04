
void FUN_140038e30(size_t param_1)

{
  void *pvVar1;
  
  pvVar1 = _aligned_malloc(param_1,0x10);
  if (pvVar1 == (void *)0x0) {
    FUN_140038e70(param_1);
    return;
  }
  return;
}

