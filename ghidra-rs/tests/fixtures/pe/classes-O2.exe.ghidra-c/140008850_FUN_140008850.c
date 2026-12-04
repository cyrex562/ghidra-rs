
ulonglong *
FUN_140008850(ulonglong *param_1,ulonglong *param_2,undefined8 param_3,undefined8 param_4)

{
  byte bVar1;
  undefined8 *puVar2;
  ulonglong *puVar3;
  ulonglong uVar4;
  bool bVar5;
  
  if (param_1 != param_2) {
    bVar1 = (byte)*param_2;
    if ((*param_1 & 1) != 0) {
      bVar5 = (bVar1 & 1) != 0;
      puVar2 = (undefined8 *)((longlong)param_2 + 1);
      if (bVar5) {
        puVar2 = (undefined8 *)param_2[2];
      }
      uVar4 = (ulonglong)(bVar1 >> 1);
      if (bVar5) {
        uVar4 = param_2[1];
      }
      puVar3 = FUN_1400088b0(param_1,puVar2,uVar4,(ulonglong)bVar1);
      return puVar3;
    }
    if ((bVar1 & 1) != 0) {
      puVar3 = FUN_1400089b0(param_1,(undefined8 *)param_2[2],param_2[1],param_4);
      return puVar3;
    }
    param_1[2] = param_2[2];
    uVar4 = param_2[1];
    *param_1 = *param_2;
    param_1[1] = uVar4;
  }
  return param_1;
}

