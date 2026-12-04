
undefined1 * FUN_14000d390(undefined1 *param_1,float param_2,undefined8 param_3,undefined8 param_4)

{
  longlong lVar1;
  uint uVar2;
  longlong lVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  double dVar6;
  undefined8 local_68;
  ulonglong uStack_60;
  longlong local_58;
  
  local_68 = 0;
  uStack_60 = 0;
  local_58 = 0;
  FUN_140006d40(&local_68,0x16,0,param_4);
  if ((local_68 & 1) == 0) {
    uVar5 = (ulonglong)((byte)local_68 >> 1);
  }
  else {
    uVar5 = uStack_60;
  }
  lVar1 = (longlong)&local_68 + 1;
  do {
    lVar3 = lVar1;
    if (((byte)local_68 & 1) != 0) {
      lVar3 = local_58;
    }
    dVar6 = (double)param_2;
    uVar2 = FUN_140036880(lVar3,uVar5 + 1,&DAT_140056c8e,(double)param_2);
    if ((int)uVar2 < 0) {
      uVar4 = uVar5 * 2 + 1;
    }
    else {
      uVar4 = (ulonglong)uVar2;
      if (uVar4 <= uVar5) {
        if ((local_68 & 1) == 0) {
          uVar5 = (ulonglong)((byte)local_68 >> 1);
        }
        else {
          uVar5 = uStack_60;
        }
        if (uVar4 < uVar5 || uVar4 - uVar5 == 0) {
          if ((local_68 & 1) == 0) {
            local_68 = CONCAT71(local_68._1_7_,(char)uVar2 * '\x02');
            *(undefined1 *)(lVar1 + uVar4) = 0;
          }
          else {
            *(undefined1 *)(local_58 + uVar4) = 0;
            uStack_60 = uVar4;
          }
        }
        else {
          FUN_140006d40(&local_68,uVar4 - uVar5,0,uVar5);
        }
        *(longlong *)(param_1 + 0x10) = local_58;
        *param_1 = (byte)local_68;
        *(undefined4 *)(param_1 + 1) = local_68._1_4_;
        *(undefined2 *)(param_1 + 5) = local_68._5_2_;
        param_1[7] = local_68._7_1_;
        *(ulonglong *)(param_1 + 8) = uStack_60;
        return param_1;
      }
    }
    if ((local_68 & 1) == 0) {
      uVar5 = (ulonglong)((byte)local_68 >> 1);
    }
    else {
      uVar5 = uStack_60;
    }
    if (uVar4 < uVar5 || uVar4 - uVar5 == 0) {
      if ((local_68 & 1) == 0) {
        local_68 = CONCAT71(local_68._1_7_,(char)uVar4 * '\x02');
        lVar3 = lVar1;
      }
      else {
        lVar3 = local_58;
        uStack_60 = uVar4;
      }
      *(undefined1 *)(lVar3 + uVar4) = 0;
    }
    else {
      FUN_140006d40(&local_68,uVar4 - uVar5,0,dVar6);
    }
    uVar5 = uVar4;
  } while( true );
}

