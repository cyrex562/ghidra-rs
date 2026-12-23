
void FUN_140090dd0(longlong *param_1,longlong param_2)

{
  longlong lVar1;
  undefined8 *puVar2;
  int iVar3;
  longlong *local_b0;
  code *local_a8;
  code *local_a0;
  undefined8 local_98;
  undefined8 uStack_90;
  longlong **local_88;
  longlong *local_80;
  longlong local_78;
  undefined8 local_70;
  undefined4 local_68;
  undefined8 *local_60;
  
  local_78 = *param_1 + 99;
  local_80 = param_1;
  do {
    while( true ) {
      local_70 = 0;
      local_60 = (undefined8 *)0x0;
      local_68 = 0;
      FUN_14009b530(&local_80,*(char **)(param_2 + 0x30));
      if ((int)local_70 != 0) break;
      if (local_70._4_4_ == 0) {
        return;
      }
    }
    local_a8 = FUN_14009b640;
    local_a0 = FUN_140089e40;
    local_98 = 0;
    uStack_90 = 0;
    local_b0 = param_1;
    local_88 = &local_80;
    if (*(longlong *)(param_2 + 0x30) != 0) {
      FUN_14007c080((longlong)&local_b0,*(longlong *)(param_2 + 0x30));
    }
    puVar2 = local_60;
    if (local_60 != (undefined8 *)0x0) {
      lVar1 = *local_80;
      if (lVar1 == 0) {
LAB_140090ed0:
        if (DAT_14011ca28 != 0) {
          iVar3 = (*DAT_14011ca60)(local_60);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(puVar2);
      }
      else if (*(longlong *)(lVar1 + 0x300) == 0) {
        if (*(undefined8 **)(lVar1 + 0x1f0) <= local_60) goto LAB_140090ed0;
        if (local_60 < *(undefined8 **)(lVar1 + 0x1e0)) {
          if (local_60 < *(undefined8 **)(lVar1 + 0x1e8)) goto LAB_140090ed0;
          *local_60 = *(undefined8 *)(lVar1 + 0x1c8);
          *(undefined8 **)(lVar1 + 0x1c8) = local_60;
        }
        else {
          *local_60 = *(undefined8 *)(lVar1 + 0x1d8);
          *(undefined8 **)(lVar1 + 0x1d8) = local_60;
        }
      }
      else {
        FUN_14001cf80(lVar1,(ulonglong)local_60);
      }
    }
    if (local_70._4_4_ == 0) {
      return;
    }
  } while( true );
}

