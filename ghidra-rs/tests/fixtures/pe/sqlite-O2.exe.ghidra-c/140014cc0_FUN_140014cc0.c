
uint FUN_140014cc0(longlong *param_1,byte *param_2,longlong param_3,longlong param_4,
                  undefined *param_5)

{
  uint uVar1;
  
  FUN_140053e20((longlong)param_1,param_2,param_3,param_4,(longlong)param_5);
  if (*(char *)((longlong)param_1 + 99) == '\0') {
    uVar1 = 0;
  }
  else {
    uVar1 = FUN_1400303b0(param_1,0);
    if (param_5 != (undefined *)0x0 && uVar1 != 0) {
      (*(code *)param_5)(param_4);
    }
  }
  return uVar1;
}

