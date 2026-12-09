
void __fastcall FUN_00401520(int *param_1)

{
  void *pvVar1;
  code *pcVar2;
  void *pvVar3;
  
  if (0xf < (uint)param_1[5]) {
    pvVar1 = (void *)*param_1;
    pvVar3 = pvVar1;
    if ((0xfff < param_1[5] + 1U) &&
       (pvVar3 = *(void **)((int)pvVar1 + -4), 0x1f < (uint)((int)pvVar1 + (-4 - (int)pvVar3)))) {
      pcVar2 = (code *)swi(0x29);
      (*pcVar2)();
      pcVar2 = (code *)swi(3);
      (*pcVar2)();
      return;
    }
    FUN_00402630(pvVar3);
  }
  param_1[4] = 0;
  param_1[5] = 0xf;
  *(undefined1 *)param_1 = 0;
  return;
}

