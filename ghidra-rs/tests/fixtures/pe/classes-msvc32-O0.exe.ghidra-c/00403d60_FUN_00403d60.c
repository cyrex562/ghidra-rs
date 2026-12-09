
void __fastcall FUN_00403d60(undefined4 *param_1)

{
  bool bVar1;
  undefined4 uVar2;
  undefined1 local_5;
  
  FUN_00403390();
  bVar1 = FUN_00403a70((int)param_1);
  if (bVar1) {
    uVar2 = FUN_00403a50(param_1);
    FUN_00403a30(uVar2,(void *)*param_1,param_1[5]);
    FUN_00403b30();
  }
  param_1[4] = 0;
  param_1[5] = 0xf;
  local_5 = 0;
  FUN_00403ee0((undefined1 *)param_1,&local_5);
  return;
}

