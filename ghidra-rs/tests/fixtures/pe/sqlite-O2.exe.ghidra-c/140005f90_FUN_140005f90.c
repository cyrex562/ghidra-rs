
void FUN_140005f90(undefined4 param_1,undefined1 (*param_2) [16],double param_3,undefined8 param_4)

{
  code *pcVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  double local_res18;
  undefined8 local_res20;
  undefined8 local_128 [28];
  double *local_48;
  longlong local_40;
  undefined8 *local_38;
  undefined4 local_30;
  ulonglong local_2c;
  ushort local_24;
  
  if (DAT_14011cba0 != (code *)0x0) {
    local_48 = &local_res18;
    local_38 = local_128;
    local_40 = 0;
    local_30 = 0xd2;
    local_2c = 0;
    local_24 = 0;
    local_res18 = param_3;
    local_res20 = param_4;
    FUN_140002f60(&local_40,param_2,local_48);
    uVar2 = DAT_14011cba8;
    pcVar1 = DAT_14011cba0;
    if (((local_38 == (undefined8 *)0x0) ||
        (*(undefined1 *)((longlong)local_38 + (local_2c >> 0x20)) = 0, (int)local_2c == 0)) ||
       ((local_24 & 0x400) != 0)) {
      puVar3 = local_38;
    }
    else {
      puVar3 = FUN_14001d270(&local_40);
    }
    (*pcVar1)(uVar2,param_1,puVar3);
  }
  return;
}

