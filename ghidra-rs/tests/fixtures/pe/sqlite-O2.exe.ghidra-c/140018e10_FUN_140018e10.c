
undefined8 FUN_140018e10(longlong param_1,uint param_2)

{
  ulonglong uVar1;
  code *pcVar2;
  
  uVar1 = (ulonglong)param_2;
  pcVar2 = FUN_140018e60;
  if ((int)param_2 < 1) {
    pcVar2 = (code *)0x0;
    uVar1 = 0;
  }
  *(code **)(param_1 + 0x168) = pcVar2;
  *(ulonglong *)(param_1 + 0x170) = uVar1;
  return 0;
}

