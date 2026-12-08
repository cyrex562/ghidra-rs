
void FUN_140002a10(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  void *pvVar1;
  longlong lVar2;
  undefined8 *puVar3;
  undefined8 local_res8;
  undefined8 local_res10;
  undefined8 local_res18 [2];
  
  local_res8 = param_1;
  local_res10 = param_2;
  local_res18[0] = param_3;
  pvVar1 = (void *)FUN_140002a00(&local_res8);
  lVar2 = FUN_140002a00(&local_res10);
  FUN_140002000();
  puVar3 = (undefined8 *)FUN_1400024d0(local_res18);
  FUN_140002ad0(pvVar1,*puVar3,lVar2 - (longlong)pvVar1,lVar2 - (longlong)pvVar1 >> 2);
  return;
}

