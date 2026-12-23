
undefined1  [16]
FUN_140023758(ulonglong param_1,ulonglong param_2,ulonglong param_3,ulonglong param_4)

{
  ulonglong uVar1;
  ulonglong uVar2;
  undefined1 auVar3 [16];
  
  uVar1 = (longlong)param_2 >> 0x3f;
  uVar2 = (longlong)param_4 >> 0x3f;
  auVar3 = FUN_14002342c((param_1 ^ uVar1) - uVar1,
                         (param_2 ^ uVar1) - (uVar1 + ((param_1 ^ uVar1) < uVar1)),
                         (param_3 ^ uVar2) - uVar2,
                         (param_4 ^ uVar2) - (uVar2 + ((param_3 ^ uVar2) < uVar2)),(ulonglong *)0x0)
  ;
  uVar1 = (longlong)(param_4 ^ param_2) >> 0x3f;
  uVar2 = auVar3._0_8_ ^ uVar1;
  auVar3._8_8_ = (auVar3._8_8_ ^ uVar1) - (uVar1 + (uVar2 < uVar1));
  auVar3._0_8_ = uVar2 - uVar1;
  return auVar3;
}

