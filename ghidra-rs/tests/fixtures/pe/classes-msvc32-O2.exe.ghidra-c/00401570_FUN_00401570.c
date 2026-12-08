
void __fastcall FUN_00401570(int *param_1)

{
  void *pvVar1;
  code *pcVar2;
  void *pvVar3;
  
  pvVar1 = (void *)*param_1;
  if (pvVar1 != (void *)0x0) {
    pvVar3 = pvVar1;
    if ((0xfff < (uint)((param_1[2] - (int)pvVar1 >> 2) * 4)) &&
       (pvVar3 = *(void **)((int)pvVar1 + -4), 0x1f < (uint)((int)pvVar1 + (-4 - (int)pvVar3)))) {
      pcVar2 = (code *)swi(0x29);
      (*pcVar2)();
      pcVar2 = (code *)swi(3);
      (*pcVar2)();
      return;
    }
    FUN_00402630(pvVar3);
    *param_1 = 0;
    param_1[1] = 0;
    param_1[2] = 0;
  }
  return;
}

