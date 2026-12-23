
undefined4
FUN_0042127e(uint param_1,uint param_2,ushort param_3,undefined4 param_4,undefined4 param_5,
            uint param_6)

{
  ushort uVar1;
  undefined4 uVar2;
  uint uVar3;
  uint uVar4;
  undefined4 *puVar5;
  
  puVar5 = &DAT_004329a0;
  uVar3 = param_1 & 0x7fff;
  uVar4 = uVar3;
  if (uVar3 < 0x7c01) {
    uVar4 = param_2 & 0x7fff;
    param_6 = uVar4;
    param_3 = (ushort)param_2;
  }
  if ((0x7c00 < uVar4) || (puVar5 = &DAT_004329a8, uVar3 == 0 && param_6 == 0)) goto LAB_004212ac;
  uVar1 = (ushort)param_1;
  if ((short)(param_3 & uVar1) < 0) {
    if ((short)uVar1 <= (short)param_3) goto LAB_004212e4;
  }
  else if ((short)param_3 <= (short)uVar1) {
LAB_004212e4:
    if (uVar1 != param_3) {
      puVar5 = &DAT_004329b8;
    }
    goto LAB_004212ac;
  }
  puVar5 = &DAT_004329b0;
LAB_004212ac:
  uVar2 = *puVar5;
  if ((puVar5[1] & 1) == 0) {
    uVar2 = 0xffffffff;
  }
  return uVar2;
}

