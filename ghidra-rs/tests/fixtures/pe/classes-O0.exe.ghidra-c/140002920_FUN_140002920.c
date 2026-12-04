
void FUN_140002920(undefined8 *param_1,int param_2,undefined8 param_3,undefined8 param_4)

{
  undefined1 auVar1 [16];
  longlong lVar2;
  undefined8 uVar3;
  bool bVar4;
  
  auVar1._8_8_ = 0;
  auVar1._0_8_ = (longlong)param_2;
  auVar1 = auVar1 * ZEXT816(8);
  lVar2 = auVar1._0_8_;
  bVar4 = auVar1._8_8_ != 0;
  if (bVar4) {
    lVar2 = -1;
  }
  uVar3 = FUN_1400076e0(lVar2,CONCAT71(auVar1._9_7_,bVar4),param_3,param_4);
  *param_1 = uVar3;
  *(int *)(param_1 + 1) = param_2;
  *(undefined4 *)((longlong)param_1 + 0xc) = 0;
  return;
}

