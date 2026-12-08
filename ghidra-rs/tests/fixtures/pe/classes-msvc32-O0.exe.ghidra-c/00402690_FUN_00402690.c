
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

void * __cdecl FUN_00402690(void *param_1,uint param_2)

{
  char *pcVar1;
  undefined4 uVar2;
  undefined1 local_25;
  char *local_24;
  undefined1 local_20 [24];
  undefined4 local_8;
  
  local_8 = DAT_00408000 ^ (uint)(local_20 + 0x1c);
  pcVar1 = (char *)FUN_00402b00((int)local_20);
  local_24 = pcVar1;
  if ((int)param_2 < 0) {
    local_24 = FUN_004028c0(pcVar1,-param_2);
    local_24 = local_24 + -1;
    *local_24 = '-';
  }
  else {
    local_24 = FUN_004028c0(pcVar1,param_2);
  }
  uVar2 = allocator<>(&local_25);
  FUN_00401dc0(param_1,local_24,pcVar1,uVar2);
  return param_1;
}

