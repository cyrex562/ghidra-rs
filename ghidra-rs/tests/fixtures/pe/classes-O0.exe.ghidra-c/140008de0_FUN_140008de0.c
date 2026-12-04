
void FUN_140008de0(undefined8 *param_1,byte *param_2,undefined8 param_3,undefined8 param_4)

{
  longlong lVar1;
  longlong *plVar2;
  byte *pbVar3;
  
  *param_1 = &PTR_FUN_1400587c0;
  if ((*param_2 & 1) == 0) {
    pbVar3 = param_2 + 1;
  }
  else {
    pbVar3 = *(byte **)(param_2 + 0x10);
  }
  lVar1 = FUN_140011c10((longlong)pbVar3);
  plVar2 = (longlong *)FUN_140007640(lVar1 + 0x19,param_2,param_3,param_4);
  *plVar2 = lVar1;
  plVar2[1] = lVar1;
  *(undefined4 *)(plVar2 + 2) = 0;
  FUN_140012c40(plVar2 + 3,(undefined8 *)pbVar3,lVar1 + 1);
  param_1[1] = plVar2 + 3;
  return;
}

