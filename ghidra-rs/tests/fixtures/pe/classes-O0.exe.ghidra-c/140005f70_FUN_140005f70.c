
longlong FUN_140005f70(longlong *param_1,undefined8 param_2,longlong *param_3,longlong param_4)

{
  longlong lVar1;
  longlong *plVar2;
  int iVar3;
  longlong lVar4;
  uint in_stack_ffffffffffffff58;
  longlong *local_90;
  longlong *local_88;
  longlong *local_80;
  longlong local_78;
  longlong local_70;
  longlong lStack_68;
  undefined8 local_60;
  int iStack_58;
  int iStack_54;
  int local_50;
  undefined4 uStack_4c;
  undefined7 local_48;
  undefined1 uStack_41;
  undefined8 local_40;
  
  lVar4 = *(longlong *)(*param_1 + -0x10);
  plVar2 = *(longlong **)(*param_1 + -8);
  lVar1 = (longlong)param_1 + lVar4;
  local_78 = param_4;
  if (((char *)plVar2[1] == (char *)param_3[1]) ||
     (iVar3 = strcmp((char *)plVar2[1],(char *)param_3[1]), iVar3 == 0)) {
    if (-1 < param_4) {
      if (lVar4 + param_4 == 0) {
        return lVar1;
      }
      return 0;
    }
    if (param_4 != -2) {
      local_70 = 0;
      lStack_68 = 0;
      local_60 = 0;
      iStack_58 = 0;
      iStack_54 = 0;
      local_50 = 0;
      uStack_4c = 0;
      local_48 = 1;
      uStack_41 = 1;
      local_40 = 0;
      local_90 = param_3;
      local_88 = param_1;
      local_80 = (longlong *)param_2;
      (**(code **)(*param_3 + 0x28))(param_3,&local_90,lVar1,lVar1,1,0);
      if ((int)local_60 == 1) {
        return lVar1;
      }
      return 0;
    }
  }
  else {
    if ((-1 < param_4) && (lVar4 = (longlong)param_1 - param_4, lVar1 <= lVar4)) {
      local_70 = 0;
      lStack_68 = 0;
      local_60 = 0;
      iStack_58 = 0;
      iStack_54 = 0;
      local_50 = 0;
      uStack_4c = 0;
      local_48 = 1;
      uStack_41 = 1;
      local_40 = 0;
      in_stack_ffffffffffffff58 = 0;
      local_90 = plVar2;
      local_88 = (longlong *)lVar4;
      local_80 = param_3;
      (**(code **)(*plVar2 + 0x28))(plVar2,&local_90,lVar1,lVar1,1,0);
      if ((int)local_60 != 0) {
        return lVar4;
      }
    }
    local_70 = 0;
    lStack_68 = 0;
    local_60 = 0;
    iStack_58 = 0;
    iStack_54 = 0;
    local_50 = 0;
    uStack_4c = 0;
    local_48 = 0;
    uStack_41 = 1;
    local_40 = 0;
    local_90 = param_3;
    local_88 = param_1;
    local_80 = (longlong *)param_2;
    local_78 = param_4;
    (**(code **)(*plVar2 + 0x30))(plVar2,&local_90,lVar1,1,in_stack_ffffffffffffff58 & 0xffffff00);
    if (iStack_54 == 1) {
      if ((int)local_60 != 1) {
        if (local_50 != 0) {
          return 0;
        }
        if (local_60._4_4_ != 1) {
          return 0;
        }
        if (iStack_58 != 1) {
          return 0;
        }
      }
      return local_70;
    }
    if ((iStack_54 == 0) && (iStack_58 == 1 && (local_60._4_4_ == 1 && local_50 == 1))) {
      return lStack_68;
    }
  }
  return 0;
}

