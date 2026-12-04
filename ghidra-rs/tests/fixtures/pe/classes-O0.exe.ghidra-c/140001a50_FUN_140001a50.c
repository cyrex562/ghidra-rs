
int FUN_140001a50(int param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  undefined1 auVar1 [16];
  longlong lVar2;
  void *pvVar3;
  bool bVar4;
  int local_24;
  int local_20;
  int local_1c;
  
  auVar1._8_8_ = 0;
  auVar1._0_8_ = (longlong)param_1;
  auVar1 = auVar1 * ZEXT816(4);
  lVar2 = auVar1._0_8_;
  bVar4 = auVar1._8_8_ != 0;
  if (bVar4) {
    lVar2 = -1;
  }
  pvVar3 = (void *)FUN_1400076e0(lVar2,CONCAT71(auVar1._9_7_,bVar4),param_3,param_4);
  for (local_1c = 0; local_1c < param_1; local_1c = local_1c + 1) {
    *(int *)((longlong)pvVar3 + (longlong)local_1c * 4) = local_1c * local_1c;
  }
  local_20 = 0;
  for (local_24 = 0; local_24 < param_1; local_24 = local_24 + 1) {
    local_20 = *(int *)((longlong)pvVar3 + (longlong)local_24 * 4) + local_20;
  }
  if (pvVar3 != (void *)0x0) {
    FUN_140007750(pvVar3);
  }
  return local_20;
}

