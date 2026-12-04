
int FUN_140039330(longlong param_1,longlong param_2,undefined8 param_3,undefined8 param_4)

{
  int iVar1;
  int iVar2;
  undefined8 *puVar3;
  undefined8 local_res20;
  
  iVar2 = -1;
  if (param_1 != 0 || param_2 != 0) {
    local_res20 = param_4;
    puVar3 = (undefined8 *)FUN_140038b20();
    iVar1 = __stdio_common_vswprintf(*puVar3,param_1,param_2,param_3,0,&local_res20);
    iVar2 = -1;
    if (-1 < iVar1) {
      iVar2 = iVar1;
    }
  }
  return iVar2;
}

