
void FUN_140003c20(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  ulonglong *puVar1;
  undefined8 local_res20;
  
  local_res20 = param_4;
  puVar1 = (ulonglong *)FUN_14002abf0();
  __stdio_common_vsprintf(*puVar1 | 2,param_1,param_2,param_3,0,&local_res20);
  return;
}

