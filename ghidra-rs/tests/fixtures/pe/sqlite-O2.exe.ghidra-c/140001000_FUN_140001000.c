
undefined8 FUN_140001000(uint param_1,longlong param_2,undefined *param_3,undefined8 param_4)

{
  int iVar1;
  uint uVar2;
  undefined8 uVar3;
  char *pcVar4;
  longlong **pplVar5;
  code *pcVar6;
  longlong lVar7;
  ulonglong uVar8;
  longlong local_40;
  longlong *local_38;
  
  pplVar5 = &local_38;
  FUN_1400d1570();
  local_38 = (longlong *)0x0;
  iVar1 = FUN_140019590((uint *)":memory:",pplVar5);
  if (iVar1 == 0) {
    if (1 < (int)param_1) {
      uVar8 = 1;
      do {
        local_40 = 0;
        pplVar5 = *(longlong ***)(param_2 + uVar8 * 8);
        pcVar6 = FUN_140001100;
        param_4 = 0;
        uVar2 = FUN_1400134a0(local_38,(double *)pplVar5,(double *)FUN_140001100,(double *)0x0,
                              &local_40);
        if (uVar2 != 0) {
          uVar3 = __acrt_iob_func(2);
          pcVar4 = "error: %s\n";
          lVar7 = local_40;
          FUN_1400d1ca0(uVar3,"error: %s\n",local_40,param_4);
          FUN_140002d50(local_40);
          FUN_140017ab0(local_38,pcVar4,lVar7,param_4);
          goto LAB_14000105f;
        }
        uVar8 = uVar8 + 1;
        param_3 = pcVar6;
      } while (param_1 != uVar8);
    }
    FUN_140017ab0(local_38,pplVar5,param_3,param_4);
    uVar3 = 0;
  }
  else {
    uVar3 = __acrt_iob_func(2);
    pcVar4 = FUN_140013c40((longlong)local_38,pplVar5,param_3,param_4);
    FUN_1400d1ca0(uVar3,"open: %s\n",pcVar4,param_4);
LAB_14000105f:
    uVar3 = 1;
  }
  return uVar3;
}

