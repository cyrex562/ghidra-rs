
void FUN_14002390c(ulonglong param_1,ulonglong param_2,ulonglong param_3,ulonglong param_4,
                  longlong *param_5)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  undefined1 auVar6 [16];
  
  uVar5 = (longlong)param_2 >> 0x3f;
  uVar4 = (longlong)param_4 >> 0x3f;
  auVar6 = FUN_14002342c((param_1 ^ uVar5) - uVar5,
                         (param_2 ^ uVar5) - (uVar5 + ((param_1 ^ uVar5) < uVar5)),
                         (param_3 ^ uVar4) - uVar4,
                         (param_4 ^ uVar4) - (uVar4 + ((param_3 ^ uVar4) < uVar4)),(ulonglong *)0x0)
  ;
  uVar5 = (longlong)(param_4 ^ param_2) >> 0x3f;
  uVar3 = auVar6._0_8_ ^ uVar5;
  uVar4 = uVar3 - uVar5;
  auVar1._8_8_ = 0;
  auVar1._0_8_ = uVar4;
  auVar2._8_8_ = 0;
  auVar2._0_8_ = param_3;
  *param_5 = param_1 - uVar4 * param_3;
  param_5[1] = param_2 - (SUB168(auVar1 * auVar2,8) + uVar4 * param_4 +
                          ((auVar6._8_8_ ^ uVar5) - (uVar5 + (uVar3 < uVar5))) * param_3 +
                         (ulonglong)(param_1 < uVar4 * param_3));
  return;
}

