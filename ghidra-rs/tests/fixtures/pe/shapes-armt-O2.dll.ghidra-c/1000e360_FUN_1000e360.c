
void FUN_1000e360(int *param_1,undefined4 param_2,int param_3,int param_4,int param_5,uint param_6)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  int *piVar4;
  undefined8 local_58;
  ulonglong local_50;
  uint local_48 [2];
  ulonglong local_40;
  undefined8 local_38;
  undefined8 local_30;
  
  uVar2 = (param_6 & 0x7fffffff) >> 0x10;
  if (0x406e < uVar2) goto LAB_1000e5da;
  uVar3 = param_6 & 0x7fffffff;
  if (uVar2 < 0x3ffe) {
    local_48[0] = 0;
    local_48[1] = 0;
    local_40 = 0x406f000000000000;
    local_50 = CONCAT44(param_6,param_5) & 0x7fffffffffffffff;
    local_58 = CONCAT44(param_4,param_3);
    FUN_10020020((uint *)&local_38,(uint *)&local_58,local_48);
    if (uVar3 < 0x7fff0000 ||
        0x7fff0000 - uVar3 < (uint)((uint)-param_5 < (uint)((uint)-param_4 < (uint)(param_3 == 0))))
    {
      if ((param_3 == 0 && param_5 == 0) && (uVar3 == 0x7fff0000 && param_4 == 0)) {
        param_3 = 0;
        param_4 = 0;
        param_5 = 0;
        param_6 = 0x7fff8000;
      }
      else {
        param_6 = param_6 & 0x80000000;
        param_3 = 0;
        param_4 = 0;
        param_5 = 0;
      }
    }
    else {
      param_6 = param_6 | 0x8000;
    }
    goto LAB_1000e5da;
  }
  local_50 = CONCAT44(param_6,param_5) & 0x7fffffffffffffff;
  local_48[0] = 0;
  local_48[1] = 0;
  local_40 = 0x406f000000000000;
  local_58 = CONCAT44(param_4,param_3);
  FUN_10020020((uint *)&local_38,(uint *)&local_58,local_48);
  local_58 = local_38;
  local_50 = local_30;
  local_48[0] = 0;
  local_48[1] = 0;
  local_40 = 0xc06f000000000000;
  FUN_10020020((uint *)&local_38,(uint *)&local_58,local_48);
  local_40 = CONCAT44(param_6,param_5) | 0x8000000000000000;
  local_58 = local_38;
  local_50 = local_30;
  local_48[1] = param_4;
  local_48[0] = param_3;
  FUN_10020020((uint *)&local_38,(uint *)&local_58,local_48);
  if ((local_30._4_4_ & 0x7fffffff) < 0x7fff0000 ||
      0x7fff0000 - (local_30._4_4_ & 0x7fffffff) <
      (uint)((uint)-(int)local_30 < (uint)((uint)-local_38._4_4_ < (uint)((uint)local_38 == 0)))) {
    bVar1 = (uint)((uint)-local_38._4_4_ < (uint)((uint)local_38 == 0)) <= (uint)-(int)local_30;
    if ((int)((0x3ffe0000 - local_30._4_4_) - (uint)bVar1) < 0 ==
        (SBORROW4(0x3ffe0000,local_30._4_4_) != SBORROW4(0x3ffe0000 - local_30._4_4_,(uint)bVar1)))
    {
      if (local_30 < 0) {
        bVar1 = (uint)((uint)-local_38._4_4_ < (uint)((uint)local_38 == 0)) <= (uint)-(int)local_30;
        if ((int)((-0x40020000 - local_30._4_4_) - (uint)bVar1) < 0 ==
            (SBORROW4(-0x40020000,local_30._4_4_) !=
            SBORROW4(-0x40020000 - local_30._4_4_,(uint)bVar1))) {
          piVar4 = &DAT_100328f0;
          if (((uint)local_38 == 0 && (int)local_30 == 0) &&
              (local_30._4_4_ == 0xbffe0000 && local_38._4_4_ == 0)) {
            piVar4 = &DAT_100328e0;
          }
        }
        else {
          piVar4 = &DAT_100328e8;
        }
      }
      else {
        piVar4 = &DAT_100328f0;
        if ((int)local_30._4_4_ < -0x40020000) {
          piVar4 = &DAT_100328e8;
        }
      }
      goto LAB_1000e558;
    }
    local_40 = CONCAT44(param_6,param_5) & 0x7fffffffffffffff;
    FUN_10020020((uint *)&local_38,(uint *)&local_58,local_48);
    local_40 = 0xbfff000000000000;
LAB_1000e598:
    local_48[0] = 0;
    local_48[1] = 0;
    FUN_10020020((uint *)&local_38,(uint *)&local_58,local_48);
  }
  else {
    piVar4 = &DAT_100328d8;
LAB_1000e558:
    if (((piVar4[1] & 1U) != 0) && (*piVar4 < 1)) {
      local_40 = CONCAT44(param_6,param_5) & 0x7fffffffffffffff;
      FUN_10020020((uint *)&local_38,(uint *)&local_58,local_48);
      local_40 = 0x3fff000000000000;
      goto LAB_1000e598;
    }
    local_40 = CONCAT44(param_6,param_5) & 0x7fffffffffffffff;
    FUN_10020020((uint *)&local_38,(uint *)&local_58,local_48);
  }
  param_5 = (int)local_30;
  param_4 = (int)((ulonglong)local_38 >> 0x20);
  param_3 = (int)local_38;
  param_6 = (uint)((ulonglong)local_30 >> 0x20) ^ param_6 & 0x80000000;
LAB_1000e5da:
  *param_1 = param_3;
  param_1[1] = param_4;
  param_1[2] = param_5;
  param_1[3] = param_6;
  return;
}

