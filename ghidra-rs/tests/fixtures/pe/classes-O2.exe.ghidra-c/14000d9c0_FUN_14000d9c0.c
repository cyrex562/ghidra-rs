
ulonglong *
FUN_14000d9c0(ulonglong *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  uint uVar1;
  undefined8 *puVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  undefined8 in_XMM1_Qa;
  undefined1 local_60 [8];
  ulonglong uStack_58;
  undefined8 *local_50;
  
  local_50 = (undefined8 *)FUN_140004c30(0x30,param_2,param_3,param_4);
  local_60 = (undefined1  [8])0x19;
  uStack_58 = 0x14;
  *local_50 = 0;
  local_50[1] = 0;
  local_50[2] = 0;
  local_50[3] = 0;
  *(undefined8 *)((longlong)local_50 + 0x1a) = 0;
  *(undefined8 *)((longlong)local_50 + 0x22) = 0;
  FUN_14000a230((ulonglong *)local_60,0x17,0);
  if (((ulonglong)(byte)local_60[0] & 1) == 0) {
    uVar4 = (ulonglong)(local_60[0] >> 1);
  }
  else {
    uVar4 = uStack_58;
  }
  do {
    puVar2 = (undefined8 *)(local_60 + 2);
    if ((local_60[0] & 1) != 0) {
      puVar2 = local_50;
    }
    uVar1 = FUN_1400368e0((longlong)puVar2,uVar4 + 1,&DAT_140056c96,in_XMM1_Qa);
    if ((int)uVar1 < 0) {
      uVar3 = uVar4 * 2 + 1;
    }
    else {
      uVar3 = (ulonglong)uVar1;
      if (uVar3 <= uVar4) {
        FUN_14000a230((ulonglong *)local_60,uVar3,0);
        param_1[2] = (ulonglong)local_50;
        *param_1 = (ulonglong)local_60;
        param_1[1] = uStack_58;
        return param_1;
      }
    }
    FUN_14000a230((ulonglong *)local_60,uVar3,0);
    uVar4 = uVar3;
  } while( true );
}

