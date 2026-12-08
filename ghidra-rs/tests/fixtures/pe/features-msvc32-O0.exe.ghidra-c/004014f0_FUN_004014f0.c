
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

undefined4 * __cdecl FUN_004014f0(undefined4 *param_1,undefined4 param_2,double param_3)

{
  int iVar1;
  undefined4 *puVar2;
  undefined4 *puVar3;
  longlong lVar4;
  int local_4c;
  undefined4 local_48 [2];
  double adStack_40 [4];
  undefined1 local_20 [16];
  undefined8 local_10;
  undefined4 local_8;
  
  local_8 = DAT_004050c0 ^ (uint)(local_20 + 0x1c);
  memset(local_48,0,0x40);
  local_48[0] = param_2;
  for (local_4c = 0; local_4c < 4; local_4c = local_4c + 1) {
    adStack_40[local_4c] = (double)local_4c + param_3;
    lVar4 = FUN_00402dc0();
    local_10 = lVar4 + local_10;
  }
  FUN_00402cb0(local_20,0x10,s_big__d_00405030,(char)param_2);
  puVar2 = local_48;
  puVar3 = param_1;
  for (iVar1 = 0x10; iVar1 != 0; iVar1 = iVar1 + -1) {
    *puVar3 = *puVar2;
    puVar2 = puVar2 + 1;
    puVar3 = puVar3 + 1;
  }
  return param_1;
}

