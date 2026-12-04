
void FUN_1400062d0(undefined8 *param_1,undefined8 *param_2,undefined8 param_3,undefined8 param_4)

{
  longlong lVar1;
  longlong *plVar2;
  undefined8 *puVar3;
  
  *param_1 = &PTR_FUN_140055738;
  puVar3 = param_2;
  lVar1 = FUN_14000f200((longlong)param_2);
  plVar2 = (longlong *)FUN_140004c30(lVar1 + 0x19,puVar3,param_3,param_4);
  *plVar2 = lVar1;
  plVar2[1] = lVar1;
  *(undefined4 *)(plVar2 + 2) = 0;
  FUN_140010230(plVar2 + 3,param_2,lVar1 + 1);
  param_1[1] = plVar2 + 3;
  return;
}

