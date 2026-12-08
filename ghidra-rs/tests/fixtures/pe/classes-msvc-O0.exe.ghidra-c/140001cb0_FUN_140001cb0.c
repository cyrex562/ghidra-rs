
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

uint FUN_140001cb0(uint param_1)

{
  int iVar1;
  undefined8 uVar2;
  undefined1 auStack_c8 [32];
  uint local_a8;
  int local_a4;
  uint local_a0;
  int local_9c;
  int local_98;
  int local_94;
  int local_90;
  int local_8c;
  int local_88;
  int local_84;
  int local_80;
  int local_7c;
  int local_78;
  uint local_74;
  uint local_70;
  longlong local_68 [6];
  undefined8 local_38 [4];
  ulonglong local_18;
  
  local_18 = DAT_140009000 ^ (ulonglong)auStack_c8;
  local_a4 = param_1 + 10;
  local_a8 = param_1;
  FUN_1400012c0(&local_a8,&local_a4);
  FUN_140003520(local_68,param_1,param_1 + 1);
  FUN_140001b30((undefined1 *)local_38,param_1);
  local_9c = FUN_140001470(param_1);
  local_98 = FUN_140001780(param_1);
  local_98 = local_9c + local_98;
  local_94 = FUN_1400018c0(param_1);
  local_94 = local_98 + local_94;
  local_90 = FUN_140001990(param_1);
  local_90 = local_94 + local_90;
  local_8c = FUN_140001a60(param_1);
  local_8c = local_90 + local_8c;
  local_88 = FUN_140001ab0(param_1);
  local_88 = local_8c + local_88;
  local_84 = FUN_1400011e0(param_1 + 3);
  local_84 = local_88 + local_84;
  local_80 = FUN_140001300(param_1);
  local_80 = local_84 + local_80;
  local_7c = FUN_140001bf0(param_1);
  local_7c = local_80 + local_7c;
  iVar1 = FUN_140005010(local_68);
  local_78 = (iVar1 + local_a8 + local_7c) - local_a4;
  uVar2 = FUN_140004ec0((longlong)local_38);
  local_a0 = local_78 + (int)uVar2;
  local_74 = FUN_140004b90();
  uVar2 = FUN_1400049f0(local_38);
  FUN_140005100("%s total=%d live=%d\n",uVar2,(ulonglong)local_a0,(ulonglong)local_74);
  local_70 = local_a0 & 0x7f;
  ~basic_string<>(local_38);
  FUN_140003a60(local_68);
  return local_70;
}

