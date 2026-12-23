
void sqlite3ResolveSelfReference
               (long *param_1,undefined8 *param_2,uint param_3,undefined8 param_4,long param_5)

{
  int iVar1;
  long *local_d8;
  undefined8 *puStack_d0;
  undefined8 local_c8;
  undefined8 uStack_c0;
  undefined8 local_b8;
  ulong uStack_b0;
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 uStack_98;
  undefined8 uStack_90;
  undefined8 local_88;
  undefined8 local_80;
  undefined8 *puStack_78;
  undefined8 uStack_70;
  undefined8 uStack_68;
  undefined8 local_60;
  undefined8 uStack_58;
  undefined8 local_50;
  undefined8 uStack_48;
  undefined8 uStack_40;
  undefined8 uStack_38;
  undefined8 local_30;
  
  puStack_d0 = &local_a0;
  local_a8 = 0;
  local_30 = 0;
  local_b8 = 0;
  uStack_c0 = 0;
  local_c8 = 0;
  uStack_98 = 0;
  local_a0 = 0;
  local_88 = 0;
  uStack_90 = 0;
  puStack_78 = (undefined8 *)0x0;
  local_80 = 0;
  uStack_68 = 0;
  uStack_70 = 0;
  uStack_58 = 0;
  local_60 = 0;
  uStack_48 = 0;
  local_50 = 0;
  uStack_38 = 0;
  uStack_40 = 0;
  if (param_2 != (undefined8 *)0x0) {
    local_88 = *param_2;
    local_a0 = 1;
    uStack_58 = 0xffffffff;
    if (param_2[0xc] != *(long *)(*(long *)(*param_1 + 0x20) + 0x38)) {
      param_3 = param_3 | 0x40000;
    }
    puStack_78 = param_2;
  }
  uStack_b0 = (ulong)(param_3 | 0x10000);
  local_d8 = param_1;
  iVar1 = sqlite3ResolveExprNames(&local_d8,param_4);
  if ((iVar1 == 0) && (param_5 != 0)) {
    sqlite3ResolveExprListNames(&local_d8,param_5);
  }
  return;
}

