
void FUN_140008ce0(undefined8 *param_1,undefined8 *param_2,undefined8 param_3,undefined8 param_4)

{
  longlong lVar1;
  longlong *plVar2;
  undefined8 *puVar3;
  
  *param_1 = &PTR_FUN_140058798;
  puVar3 = param_2;
  lVar1 = FUN_140011c10((longlong)param_2);
  plVar2 = (longlong *)FUN_140007640(lVar1 + 0x19,puVar3,param_3,param_4);
  *plVar2 = lVar1;
  plVar2[1] = lVar1;
  *(undefined4 *)(plVar2 + 2) = 0;
  FUN_140012c40(plVar2 + 3,param_2,lVar1 + 1);
  param_1[1] = plVar2 + 3;
  return;
}

