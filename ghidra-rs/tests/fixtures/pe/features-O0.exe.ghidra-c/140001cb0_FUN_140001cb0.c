
double FUN_140001cb0(int param_1,double param_2,undefined8 param_3,undefined8 param_4)

{
  ulonglong uVar1;
  double dVar2;
  double local_res10;
  undefined8 local_res18;
  undefined8 local_res20;
  undefined1 auStack_88 [128];
  
  uVar1 = DAT_140038038 ^ (ulonglong)(auStack_88 + 0x80);
  local_res10 = param_2;
  local_res18 = param_3;
  local_res20 = param_4;
  dVar2 = FUN_140001c50(param_1,&local_res10);
  if (DAT_140038038 != (uVar1 ^ (ulonglong)(auStack_88 + 0x80))) {
    FUN_140004a40();
  }
  return dVar2;
}

