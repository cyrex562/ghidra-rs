
undefined4
FUN_14001f420(undefined4 param_1,uint param_2,undefined8 param_3,longlong param_4,uint param_5)

{
  byte *pbVar1;
  byte local_238 [512];
  
  local_238[0] = 0;
  pbVar1 = local_238;
  FUN_14001f4e0(param_2,500,(longlong)pbVar1);
  while ((0xd < *pbVar1 || ((0x2401U >> (*pbVar1 & 0x1f) & 1) == 0))) {
    pbVar1 = pbVar1 + 1;
  }
  *pbVar1 = 0;
  FUN_140005f90(param_1,(undefined1 (*) [16])"os_win.c:%d: (%lu) %s(%s) - %s",
                (double)(ulonglong)param_5,(ulonglong)param_2);
  return param_1;
}

