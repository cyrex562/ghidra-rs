
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

int FUN_140001470(int param_1)

{
  int iVar1;
  undefined1 auStack_c8 [32];
  int local_a8;
  int local_a4;
  int local_a0;
  int local_9c;
  int local_98;
  int local_94;
  longlong *local_90;
  undefined8 *local_88;
  longlong *local_80;
  undefined8 *local_78;
  undefined8 *local_70;
  undefined8 *local_68;
  undefined8 *local_60;
  longlong *local_58;
  undefined8 *local_50;
  undefined8 *local_48;
  longlong local_40;
  undefined8 local_38;
  longlong *aplStack_30 [3];
  ulonglong local_18;
  
  local_18 = DAT_140009000 ^ (ulonglong)auStack_c8;
  local_88 = (undefined8 *)FUN_140005160(0x18);
  if (local_88 == (undefined8 *)0x0) {
    local_80 = (longlong *)0x0;
  }
  else {
    local_80 = FUN_140003580(local_88,10,param_1 + 2,3);
  }
  local_58 = local_80;
  aplStack_30[0] = local_80;
  local_78 = (undefined8 *)FUN_140005160(0x20);
  if (local_78 == (undefined8 *)0x0) {
    local_70 = (undefined8 *)0x0;
  }
  else {
    local_70 = FUN_140003620(local_78,0xb,param_1 + 1);
  }
  local_50 = local_70;
  aplStack_30[1] = local_70;
  local_68 = (undefined8 *)FUN_140005160(0x18);
  if (local_68 == (undefined8 *)0x0) {
    local_60 = (undefined8 *)0x0;
  }
  else {
    local_60 = FUN_140003440(local_68,0xc,param_1);
  }
  local_48 = local_60;
  aplStack_30[2] = local_60;
  local_a4 = 0;
  for (local_a8 = 0; local_a8 < 3; local_a8 = local_a8 + 1) {
    local_9c = (**(code **)(*aplStack_30[local_a8] + 8))(aplStack_30[local_a8]);
    local_40 = *aplStack_30[local_a8];
    local_98 = (**(code **)(local_40 + 0x10))(aplStack_30[local_a8]);
    local_98 = local_9c + local_98;
    iVar1 = FUN_140001100(aplStack_30[local_a8]);
    local_a4 = iVar1 + local_a4 + local_98;
  }
  iVar1 = FUN_1400011b0(aplStack_30[1]);
  local_a4 = local_a4 + iVar1;
  FUN_140004af0((longlong)aplStack_30[0],param_1);
  local_94 = (**(code **)(*aplStack_30[0] + 8))(aplStack_30[0]);
  iVar1 = FUN_140004b90();
  local_a4 = iVar1 + local_a4 + local_94;
  for (local_a0 = 0; local_a0 < 3; local_a0 = local_a0 + 1) {
    local_90 = aplStack_30[local_a0];
    if (local_90 == (longlong *)0x0) {
      local_38 = 0;
    }
    else {
      local_38 = (**(code **)*local_90)(local_90,1);
    }
  }
  iVar1 = FUN_140004b90();
  return local_a4 + iVar1;
}

