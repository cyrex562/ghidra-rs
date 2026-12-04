
ulonglong *
FUN_1400104f0(ulonglong *param_1,undefined1 (*param_2) [10],undefined8 param_3,undefined8 param_4)

{
  uint uVar1;
  undefined8 *puVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  undefined1 local_78 [2] [10];
  undefined1 local_5c [10];
  undefined1 local_50 [8];
  ulonglong uStack_48;
  undefined8 *local_40;
  
  local_5c = *param_2;
  local_40 = (undefined8 *)FUN_140007640(0x30,param_2,param_3,param_4);
  local_50 = (undefined1  [8])0x19;
  uStack_48 = 0x14;
  *local_40 = 0;
  local_40[1] = 0;
  local_40[2] = 0;
  local_40[3] = 0;
  *(undefined8 *)((longlong)local_40 + 0x1a) = 0;
  *(undefined8 *)((longlong)local_40 + 0x22) = 0;
  FUN_14000cc40((ulonglong *)local_50,0x17,0);
  if (((ulonglong)(byte)local_50[0] & 1) == 0) {
    uVar4 = (ulonglong)(local_50[0] >> 1);
  }
  else {
    uVar4 = uStack_48;
  }
  do {
    puVar2 = (undefined8 *)(local_50 + 2);
    if ((local_50[0] & 1) != 0) {
      puVar2 = local_40;
    }
    local_78[0] = local_5c;
    uVar1 = FUN_140039330((longlong)puVar2,uVar4 + 1,&DAT_140059cfc,local_78);
    if ((int)uVar1 < 0) {
      uVar3 = uVar4 * 2 + 1;
    }
    else {
      uVar3 = (ulonglong)uVar1;
      if (uVar3 <= uVar4) {
        FUN_14000cc40((ulonglong *)local_50,uVar3,0);
        param_1[2] = (ulonglong)local_40;
        *param_1 = (ulonglong)local_50;
        param_1[1] = uStack_48;
        return param_1;
      }
    }
    FUN_14000cc40((ulonglong *)local_50,uVar3,0);
    uVar4 = uVar3;
  } while( true );
}

