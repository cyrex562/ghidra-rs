
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

undefined1 * FUN_1400016f0(undefined1 *param_1,uint param_2,double param_3)

{
  longlong lVar1;
  uint *puVar2;
  undefined1 *puVar3;
  undefined1 auStack_98 [32];
  int local_78;
  uint local_68 [2];
  double adStack_60 [4];
  char local_40 [16];
  longlong local_30;
  ulonglong local_28;
  
  local_28 = DAT_1400070c0 ^ (ulonglong)auStack_98;
  memset(local_68,0,0x40);
  local_68[0] = param_2;
  for (local_78 = 0; local_78 < 4; local_78 = local_78 + 1) {
    adStack_60[local_78] = param_3 + (double)local_78;
    local_30 = local_30 + (longlong)adStack_60[local_78];
  }
  snprintf(local_40,0x10,s_big__d_140007030,(ulonglong)param_2);
  puVar2 = local_68;
  puVar3 = param_1;
  for (lVar1 = 0x40; lVar1 != 0; lVar1 = lVar1 + -1) {
    *puVar3 = (char)*puVar2;
    puVar2 = (uint *)((longlong)puVar2 + 1);
    puVar3 = puVar3 + 1;
  }
  return param_1;
}

