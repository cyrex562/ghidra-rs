
undefined1 *
FUN_140010100(undefined1 *param_1,undefined1 (*param_2) [10],undefined8 param_3,undefined8 param_4)

{
  longlong lVar1;
  uint uVar2;
  longlong lVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  undefined1 (*pauVar6) [10];
  undefined1 local_78 [2] [10];
  undefined1 local_64 [10];
  undefined8 local_58;
  ulonglong uStack_50;
  longlong local_48;
  
  local_64 = *param_2;
  local_58 = 0;
  uStack_50 = 0;
  local_48 = 0;
  FUN_140009750(&local_58,0x16,0,param_4);
  if ((local_58 & 1) == 0) {
    uVar5 = (ulonglong)((byte)local_58 >> 1);
  }
  else {
    uVar5 = uStack_50;
  }
  lVar1 = (longlong)&local_58 + 1;
  do {
    lVar3 = lVar1;
    if (((byte)local_58 & 1) != 0) {
      lVar3 = local_48;
    }
    local_78[0] = local_64;
    pauVar6 = local_78;
    uVar2 = FUN_1400392d0(lVar3,uVar5 + 1,&DAT_140059cf1,local_78);
    if ((int)uVar2 < 0) {
      uVar4 = uVar5 * 2 + 1;
    }
    else {
      uVar4 = (ulonglong)uVar2;
      if (uVar4 <= uVar5) {
        if ((local_58 & 1) == 0) {
          uVar5 = (ulonglong)((byte)local_58 >> 1);
        }
        else {
          uVar5 = uStack_50;
        }
        if (uVar4 < uVar5 || uVar4 - uVar5 == 0) {
          if ((local_58 & 1) == 0) {
            local_58 = CONCAT71(local_58._1_7_,(char)uVar2 * '\x02');
            *(undefined1 *)(lVar1 + uVar4) = 0;
          }
          else {
            *(undefined1 *)(local_48 + uVar4) = 0;
            uStack_50 = uVar4;
          }
        }
        else {
          FUN_140009750(&local_58,uVar4 - uVar5,0,uVar5);
        }
        *(longlong *)(param_1 + 0x10) = local_48;
        *param_1 = (byte)local_58;
        *(undefined4 *)(param_1 + 1) = local_58._1_4_;
        *(undefined2 *)(param_1 + 5) = local_58._5_2_;
        param_1[7] = local_58._7_1_;
        *(ulonglong *)(param_1 + 8) = uStack_50;
        return param_1;
      }
    }
    if ((local_58 & 1) == 0) {
      uVar5 = (ulonglong)((byte)local_58 >> 1);
    }
    else {
      uVar5 = uStack_50;
    }
    if (uVar4 < uVar5 || uVar4 - uVar5 == 0) {
      if ((local_58 & 1) == 0) {
        local_58 = CONCAT71(local_58._1_7_,(char)uVar4 * '\x02');
        lVar3 = lVar1;
      }
      else {
        lVar3 = local_48;
        uStack_50 = uVar4;
      }
      *(undefined1 *)(lVar3 + uVar4) = 0;
    }
    else {
      FUN_140009750(&local_58,uVar4 - uVar5,0,pauVar6);
    }
    uVar5 = uVar4;
  } while( true );
}

