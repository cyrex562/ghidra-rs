
DWORD FUN_14004f840(uintptr_t *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  DWORD DVar1;
  undefined8 *_ArgList;
  uintptr_t uVar2;
  
  _ArgList = (undefined8 *)FUN_140004c30(0x10,param_2,param_3,param_4);
  *_ArgList = param_2;
  _ArgList[1] = param_3;
  uVar2 = _beginthreadex((void *)0x0,0,FUN_14004f8b0,_ArgList,0,(uint *)0x0);
  *param_1 = uVar2;
  if (uVar2 == 0) {
                    /* WARNING: Could not recover jumptable at 0x00014004f8a7. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    DVar1 = GetLastError();
    return DVar1;
  }
  return 0;
}

