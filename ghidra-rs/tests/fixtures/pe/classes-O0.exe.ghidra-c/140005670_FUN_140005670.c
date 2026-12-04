
void FUN_140005670(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  undefined8 uVar1;
  undefined8 *puVar2;
  undefined8 uVar3;
  undefined8 local_res10;
  undefined8 local_res18;
  undefined8 local_res20;
  
  local_res10 = param_2;
  local_res18 = param_3;
  local_res20 = param_4;
  puVar2 = (undefined8 *)FUN_140038b20();
  uVar1 = *puVar2;
  uVar3 = __acrt_iob_func(1);
  __stdio_common_vfprintf(uVar1,uVar3,param_1,0,&local_res10);
  return;
}

