
void FUN_1400047a0(longlong *param_1)

{
  longlong lVar1;
  void *pvVar2;
  longlong lVar3;
  
  if (*(longlong *)*param_1 != 0) {
    FUN_140004810((longlong *)*param_1);
    FUN_1400042e0((longlong *)*param_1);
    lVar1 = *param_1;
    pvVar2 = *(void **)*param_1;
    lVar3 = FUN_140003770((longlong *)*param_1);
    FUN_140004590(lVar1 + 0x10,pvVar2,lVar3);
  }
  return;
}

