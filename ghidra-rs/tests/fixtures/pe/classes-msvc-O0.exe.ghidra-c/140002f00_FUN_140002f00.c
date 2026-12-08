
longlong FUN_140002f00(undefined8 param_1,undefined8 param_2,longlong param_3,undefined8 param_4)

{
  longlong lVar1;
  longlong lVar2;
  undefined8 uVar3;
  undefined8 local_res8;
  undefined8 local_res10;
  longlong local_res18;
  undefined8 local_res20;
  
  local_res8 = param_1;
  local_res10 = param_2;
  local_res18 = param_3;
  local_res20 = param_4;
  lVar1 = FUN_140002a00(&local_res8);
  lVar2 = FUN_140002a00(&local_res10);
  uVar3 = FUN_1400024d0(local_res18);
  FUN_1400024e0(lVar1,lVar2,uVar3);
  return local_res18 + (lVar2 - lVar1 >> 2) * 4;
}

