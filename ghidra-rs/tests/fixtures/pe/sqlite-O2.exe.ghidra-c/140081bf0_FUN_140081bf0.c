
void FUN_140081bf0(longlong *param_1,undefined8 *param_2,uint param_3,longlong param_4,int *param_5)

{
  bool bVar1;
  undefined8 local_c8;
  undefined8 uStack_c0;
  undefined8 local_b8;
  undefined8 uStack_b0;
  undefined8 local_a8;
  undefined8 *puStack_a0;
  undefined8 local_98;
  undefined8 uStack_90;
  undefined8 local_88;
  undefined8 uStack_80;
  undefined8 local_78;
  undefined8 uStack_70;
  undefined8 local_68;
  undefined8 uStack_60;
  undefined8 local_58;
  longlong *local_48;
  undefined8 *local_40;
  undefined8 local_38;
  undefined8 uStack_30;
  undefined8 local_28;
  ulonglong uStack_20;
  undefined8 local_18;
  
  local_28 = 0;
  local_38 = 0;
  uStack_30 = 0;
  local_18 = 0;
  local_c8 = 0;
  uStack_c0 = 0;
  local_b8 = 0;
  uStack_b0 = 0;
  local_a8 = 0;
  puStack_a0 = (undefined8 *)0x0;
  local_98 = 0;
  uStack_90 = 0;
  local_88 = 0;
  uStack_80 = 0;
  local_78 = 0;
  uStack_70 = 0;
  local_68 = 0;
  uStack_60 = 0;
  local_58 = 0;
  if (param_2 != (undefined8 *)0x0) {
    local_c8 = 1;
    uStack_b0 = *param_2;
    uStack_80 = 0xffffffff00000000;
    puStack_a0 = param_2;
    if (param_2[0xc] != *(longlong *)(*(longlong *)(*param_1 + 0x20) + 0x38)) {
      param_3 = param_3 | 0x40000;
    }
  }
  local_40 = &local_c8;
  uStack_20 = (ulonglong)(param_3 | 0x10000);
  local_48 = param_1;
  bVar1 = FUN_140082ca0(&local_48,param_4);
  if (param_5 != (int *)0x0 && !bVar1) {
    FUN_140082d90(&local_48,param_5);
  }
  return;
}

