
undefined4
FUN_140001d30(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  undefined4 uVar1;
  ulonglong uVar2;
  undefined8 local_res20;
  undefined1 auStack_88 [128];
  
  uVar2 = DAT_140038038 ^ (ulonglong)(auStack_88 + 0x80);
  local_res20 = param_4;
  uVar1 = FUN_140003c80(param_1,param_2,param_3,&local_res20);
  if (DAT_140038038 != (uVar2 ^ (ulonglong)(auStack_88 + 0x80))) {
    FUN_140004a40();
  }
  return uVar1;
}

